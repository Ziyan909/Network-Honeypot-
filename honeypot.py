#!/usr/bin/env python3
"""
Network Honeypot
=================

A multi-threaded network honeypot for detecting port scans, malware probes,
and unauthorized access attempts.

This honeypot listens on common service ports and logs all connection attempts
with source IP, destination port, and timestamp information. It includes
optional banner deception to trick automated scanning tools.

FEATURES:
    - Multi-threaded concurrent listening on multiple ports
    - Thread-safe logging to append-only file
    - Real-time colored terminal alerts
    - Configurable deception banners
    - Graceful shutdown handling
    - Clean, maintainable class-based architecture

MONITORED PORTS:
    21   - FTP (File Transfer Protocol)
    22   - SSH (Secure Shell)
    23   - TELNET (Remote Terminal)
    80   - HTTP (Web Server)
    443  - HTTPS (Secure Web Server)
    3306 - MySQL (Database)
    8080 - HTTP-ALT (Alternative Web)

SECURITY NOTE:
    This is a passive monitoring tool. It does NOT provide actual services.
    All connections are logged and immediately closed.

Author: Security Engineer
Version: 1.0.0
"""

import socket
import threading
import logging
import sys
import signal
import time
from datetime import datetime
from typing import Dict, Optional, Tuple
from pathlib import Path

# ANSI color codes for terminal output
class Colors:
    """ANSI color codes for terminal output."""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    RESET = '\033[0m'
    BOLD = '\033[1m'


# Configuration
LOG_FILE = "network_log.txt"
BIND_ADDRESS = "0.0.0.0"  # Listen on all interfaces

# Honeypot ports and their deception banners
HONEYPOT_PORTS = {
    21: "220 FTP Server ready\r\n",           # FTP
    22: "SSH-2.0-OpenSSH_7.4\r\n",            # SSH
    23: "Welcome to Telnet Service\r\n",      # TELNET
    80: "HTTP/1.1 200 OK\r\n\r\n",            # HTTP
    443: "",                                   # HTTPS (no banner for SSL)
    3306: "5.7.0-mysql_server\x00",           # MySQL
    8080: "HTTP/1.1 200 OK\r\n\r\n"           # HTTP-ALT
}

# Thread-safe lock for logging
log_lock = threading.Lock()


class Honeypot:
    """
    Multi-threaded network honeypot for detecting unauthorized access attempts.
    
    This class implements a honeypot that listens on multiple ports simultaneously,
    logs all connection attempts, and optionally sends deception banners to
    trick automated scanning tools.
    
    Attributes:
        ports (Dict[int, str]): Dictionary of port numbers and their banners
        send_banners (bool): Whether to send deception banners
        running (bool): Flag to control honeypot operation
        threads (list): List of listener threads
        sockets (list): List of active server sockets
    """
    
    def __init__(self, ports: Dict[int, str], send_banners: bool = True):
        """
        Initialize the honeypot.
        
        Args:
            ports: Dictionary mapping port numbers to banner strings
            send_banners: Whether to send deception banners to clients
        """
        self.ports = ports
        self.send_banners = send_banners
        self.running = False
        self.threads = []
        self.sockets = []
        
        # Setup logging
        self._setup_logging()
        
        # Register signal handler for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _setup_logging(self) -> None:
        """
        Configure thread-safe logging to file and console.
        
        Sets up a logging configuration that writes to both a file
        (network_log.txt) and the console with appropriate formatting.
        """
        logging.basicConfig(
            level=logging.INFO,
            format='%(message)s',
            handlers=[
                logging.FileHandler(LOG_FILE, mode='a'),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def _signal_handler(self, signum: int, frame) -> None:
        """
        Handle interrupt signals for graceful shutdown.
        
        Args:
            signum: Signal number
            frame: Current stack frame
        """
        print(f"\n\n{Colors.YELLOW}[!] Shutdown signal received...{Colors.RESET}")
        self.stop()
    
    def _log_connection(self, source_ip: str, source_port: int, 
                       dest_port: int, event: str = "Connection Detected") -> None:
        """
        Thread-safe logging of connection attempts.
        
        Logs connection information to both file and terminal with
        timestamp, source details, and event description.
        
        Args:
            source_ip: Source IP address
            source_port: Source port number
            dest_port: Destination port number
            event: Event description (default: "Connection Detected")
        """
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # File log format (no color)
        log_message = f"[{timestamp}] | {source_ip}:{source_port} | Port {dest_port} | Event: {event}"
        
        # Terminal log format (with color)
        terminal_message = (
            f"{Colors.BOLD}[{Colors.CYAN}{timestamp}{Colors.RESET}{Colors.BOLD}]{Colors.RESET} | "
            f"{Colors.RED}{source_ip}:{source_port}{Colors.RESET} | "
            f"{Colors.MAGENTA}Port {dest_port}{Colors.RESET} | "
            f"{Colors.YELLOW}Event: {event}{Colors.RESET}"
        )
        
        # Thread-safe logging
        with log_lock:
            # Write to file (no color codes)
            with open(LOG_FILE, 'a') as f:
                f.write(log_message + '\n')
            
            # Print to terminal (with colors)
            print(terminal_message)
    
    def _get_service_name(self, port: int) -> str:
        """
        Get service name for a given port.
        
        Args:
            port: Port number
            
        Returns:
            Service name as string
        """
        service_names = {
            21: "FTP",
            22: "SSH",
            23: "TELNET",
            80: "HTTP",
            443: "HTTPS",
            3306: "MySQL",
            8080: "HTTP-ALT"
        }
        return service_names.get(port, "Unknown")
    
    def _handle_client(self, client_socket: socket.socket, 
                      client_address: Tuple[str, int], port: int) -> None:
        """
        Handle individual client connection.
        
        Logs the connection, optionally sends a deception banner,
        and closes the connection.
        
        Args:
            client_socket: Client socket object
            client_address: Tuple of (IP address, port)
            port: Destination port number
        """
        source_ip, source_port = client_address
        service = self._get_service_name(port)
        
        try:
            # Log connection attempt
            self._log_connection(source_ip, source_port, port, 
                               f"{service} Connection Attempt")
            
            # Send deception banner if enabled
            if self.send_banners and port in self.ports:
                banner = self.ports[port]
                if banner:
                    try:
                        client_socket.send(banner.encode('utf-8', errors='ignore'))
                        time.sleep(0.1)  # Brief delay to ensure delivery
                    except Exception as e:
                        pass  # Silently ignore banner send failures
            
            # Close connection immediately
            client_socket.close()
            
        except Exception as e:
            self.logger.error(f"Error handling client: {e}")
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def _listen_on_port(self, port: int) -> None:
        """
        Listen for connections on a specific port.
        
        Creates a server socket, binds to the port, and accepts
        connections in a loop. Each connection is handled in a
        separate thread.
        
        Args:
            port: Port number to listen on
        """
        server_socket = None
        
        try:
            # Create socket
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            # Bind to port
            server_socket.bind((BIND_ADDRESS, port))
            server_socket.listen(5)
            
            # Set timeout for non-blocking accept
            server_socket.settimeout(1.0)
            
            # Store socket for cleanup
            self.sockets.append(server_socket)
            
            service = self._get_service_name(port)
            print(f"{Colors.GREEN}[+] Honeypot listening on port {port} ({service}){Colors.RESET}")
            
            # Accept connections
            while self.running:
                try:
                    client_socket, client_address = server_socket.accept()
                    
                    # Handle client in separate thread
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address, port),
                        daemon=True
                    )
                    client_thread.start()
                    
                except socket.timeout:
                    continue  # Check if still running
                except Exception as e:
                    if self.running:
                        self.logger.error(f"Error accepting connection on port {port}: {e}")
        
        except PermissionError:
            print(f"{Colors.RED}[ERROR] Permission denied for port {port}. "
                  f"Try running with sudo/admin privileges.{Colors.RESET}")
        except OSError as e:
            print(f"{Colors.RED}[ERROR] Cannot bind to port {port}: {e}{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[ERROR] Unexpected error on port {port}: {e}{Colors.RESET}")
        finally:
            if server_socket:
                try:
                    server_socket.close()
                except:
                    pass
    
    def start(self) -> None:
        """
        Start the honeypot.
        
        Spawns listener threads for all configured ports and begins
        monitoring for connection attempts.
        """
        self.running = True
        
        # Print banner
        self._print_banner()
        
        # Create log file if it doesn't exist
        Path(LOG_FILE).touch(exist_ok=True)
        
        print(f"\n{Colors.CYAN}[*] Starting Network Honeypot...{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Logging to: {LOG_FILE}{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Banner deception: {'ENABLED' if self.send_banners else 'DISABLED'}{Colors.RESET}\n")
        
        # Start listener threads
        for port in self.ports.keys():
            thread = threading.Thread(
                target=self._listen_on_port,
                args=(port,),
                daemon=True
            )
            thread.start()
            self.threads.append(thread)
        
        print(f"\n{Colors.GREEN}{Colors.BOLD}[✓] Honeypot is active and monitoring...{Colors.RESET}")
        print(f"{Colors.YELLOW}[!] Press Ctrl+C to stop{Colors.RESET}\n")
        print("=" * 80 + "\n")
        
        # Keep main thread alive
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()
    
    def stop(self) -> None:
        """
        Stop the honeypot gracefully.
        
        Sets the running flag to False, closes all sockets,
        and waits for threads to complete.
        """
        if not self.running:
            return
        
        self.running = False
        
        print(f"\n{Colors.YELLOW}[*] Stopping honeypot...{Colors.RESET}")
        
        # Close all sockets
        for sock in self.sockets:
            try:
                sock.close()
            except:
                pass
        
        # Wait for threads (with timeout)
        for thread in self.threads:
            thread.join(timeout=2.0)
        
        print(f"{Colors.GREEN}[✓] Honeypot stopped successfully{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Log file: {LOG_FILE}{Colors.RESET}\n")
    
    def _print_banner(self) -> None:
        """Print ASCII art banner."""
        banner = f"""
{Colors.CYAN}
╔═══════════════════════════════════════════════════════════════════╗
║                    NETWORK HONEYPOT v1.0                          ║
║                  Multi-Threaded Security Monitor                  ║
║                                                                   ║
║          "Observe silently, detect proactively"                   ║
╚═══════════════════════════════════════════════════════════════════╝
{Colors.RESET}
        """
        print(banner)


def main():
    """
    Main entry point for the honeypot application.
    
    Initializes and starts the honeypot with default configuration.
    Handles graceful shutdown on keyboard interrupt.
    """
    print(f"{Colors.BOLD}Network Honeypot - Unauthorized Access Detection System{Colors.RESET}\n")
    
    try:
        # Initialize honeypot with deception banners enabled
        honeypot = Honeypot(HONEYPOT_PORTS, send_banners=True)
        
        # Start monitoring
        honeypot.start()
        
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Interrupted by user{Colors.RESET}")
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.RED}[ERROR] Fatal error: {e}{Colors.RESET}")
        sys.exit(1)


if __name__ == "__main__":
    main()
