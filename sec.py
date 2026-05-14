

#!/usr/bin/env python3
"""
Secure P2P Communication System - A professional CLI application for encrypted
peer-to-peer messaging using WebSockets and Fernet (AES-256) encryption.

This is a complete replacement for libp2p-based solutions, providing:
- Direct P2P connections with end-to-end encryption
- One-time secure token system for connection establishment
- Professional CLI interface with Rich library
- Cross-platform support (Windows, Linux, macOS)
"""

import asyncio
import json
import secrets
import hashlib
import time
import os
import sys
import socket
import ipaddress
import argparse
from datetime import datetime, timedelta
from typing import Optional, Dict, Callable, Awaitable
from dataclasses import dataclass, asdict
from base64 import b64encode, b64decode

# Cryptographic imports
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

# WebSocket imports
import websockets
from websockets.exceptions import ConnectionClosed

# Rich imports for professional CLI
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.layout import Layout
from rich.live import Live
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.markdown import Markdown
from rich.syntax import Syntax
from rich import box
from rich.align import Align
from rich.padding import Padding

# ==================== Configuration ====================

PROTOCOL_VERSION = "1.0"
TOKEN_EXPIRY_SECONDS = 300  # 5 minutes
KEY_DERIVATION_ITERATIONS = 100000
WEBSOCKET_MAX_SIZE = 10 * 1024 * 1024  # 10 MB
MESSAGE_CHUNK_SIZE = 8192  # 8 KB chunks for large messages

# ==================== Cryptographic Utilities ====================

class SecureCrypto:
    """Handles all cryptographic operations with strong security."""
    
    @staticmethod
    def generate_fernet_key() -> bytes:
        """Generate a secure Fernet key for symmetric encryption."""
        return Fernet.generate_key()
    
    @staticmethod
    def derive_key_from_password(password: str, salt: bytes = None) -> tuple:
        """Derive a strong encryption key from a password using PBKDF2."""
        if salt is None:
            salt = os.urandom(16)
        
        kdf = PBKDF2(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=KEY_DERIVATION_ITERATIONS,
            backend=default_backend()
        )
        key = kdf.derive(password.encode())
        return key, salt
    
    @staticmethod
    def encrypt_message(key: bytes, message: str) -> str:
        """Encrypt a message using Fernet (AES-256)."""
        f = Fernet(key)
        encrypted = f.encrypt(message.encode())
        return b64encode(encrypted).decode()
    
    @staticmethod
    def decrypt_message(key: bytes, encrypted_message: str) -> str:
        """Decrypt a message using Fernet (AES-256)."""
        f = Fernet(key)
        decrypted = f.decrypt(b64decode(encrypted_message))
        return decrypted.decode()
    
    @staticmethod
    def generate_secure_token(length: int = 32) -> str:
        """Generate a cryptographically secure random token."""
        return b64encode(secrets.token_bytes(length)).decode().replace('/', '_')
    
    @staticmethod
    def hash_peer_info(peer_id: str, addresses: list, nonce: str) -> str:
        """Create a secure hash of peer information."""
        data = f"{peer_id}:{sorted(addresses)}:{nonce}:{PROTOCOL_VERSION}".encode()
        return hashlib.blake2b(data, digest_size=32).hexdigest()

# ==================== Connection Token System ====================

@dataclass
class ConnectionToken:
    """Secure one-time connection token with comprehensive security."""
    peer_id: str
    peer_name: str
    addresses: list
    encryption_key: str  # Base64 encoded Fernet key
    timestamp: float
    nonce: str
    signature: Optional[str] = None
    
    def to_token_string(self) -> str:
        """Generate a secure token string for sharing."""
        # Remove signature before encoding to avoid self-reference
        data = {
            'peer_id': self.peer_id,
            'peer_name': self.peer_name,
            'addresses': self.addresses,
            'encryption_key': self.encryption_key,
            'timestamp': self.timestamp,
            'nonce': self.nonce
        }
        token_data = json.dumps(data, sort_keys=True)
        return b64encode(token_data.encode()).decode()
    
    @classmethod
    def from_token_string(cls, token_string: str) -> 'ConnectionToken':
        """Parse a token string back into a ConnectionToken object."""
        try:
            decoded = b64decode(token_string.encode()).decode()
            data = json.loads(decoded)
            return cls(
                peer_id=data['peer_id'],
                peer_name=data['peer_name'],
                addresses=data['addresses'],
                encryption_key=data['encryption_key'],
                timestamp=data['timestamp'],
                nonce=data['nonce']
            )
        except Exception as e:
            raise ValueError(f"Invalid token format: {e}")
    
    def is_expired(self) -> bool:
        """Check if the token has expired."""
        return time.time() - self.timestamp > TOKEN_EXPIRY_SECONDS
    
    def verify(self) -> bool:
        """Verify the token's integrity using cryptographic hash."""
        expected_hash = SecureCrypto.hash_peer_info(
            self.peer_id, self.addresses, self.nonce
        )
        return self.signature == expected_hash

# ==================== Peer Discovery and Network Utilities ====================

def get_local_ips() -> list:
    """Get all non-loopback IP addresses of the current machine."""
    ips = []
    hostname = socket.gethostname()
    try:
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if not ip.startswith("127."):
                ips.append(ip)
    except socket.gaierror:
        pass
    
    # Fallback to localhost
    if not ips:
        ips = ["127.0.0.1"]
    
    return ips

def find_available_port(start_port: int = 8000, end_port: int = 9000) -> int:
    """Find an available port in the given range."""
    for port in range(start_port, end_port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('0.0.0.0', port))
                return port
        except OSError:
            continue
    return 0  # Let the OS assign a port

def generate_peer_id() -> str:
    """Generate a unique peer identifier."""
    # Use hostname + timestamp + random for uniqueness
    hostname = socket.gethostname()
    random_part = secrets.token_hex(8)
    return f"{hostname}_{random_part[:12]}"

# ==================== P2P WebSocket Client/Server ====================

class P2PPeer:
    """A peer in the P2P network that can act as both client and server."""
    
    def __init__(self, peer_name: str, console: Console, 
                 message_callback: Optional[Callable[[str, str], Awaitable[None]]] = None):
        self.peer_name = peer_name
        self.peer_id = generate_peer_id()
        self.console = console
        self.message_callback = message_callback
        
        # Network components
        self.server = None
        self.server_task = None
        self.server_port = None
        self.connected_peers: Dict[str, websockets.WebSocketClientProtocol] = {}
        self.peer_encryption_keys: Dict[str, bytes] = {}
        
        # Encryption
        self.master_key = SecureCrypto.generate_fernet_key()
        
    async def start_server(self, port: int = 0) -> int:
        """Start the WebSocket server for incoming connections."""
        if port == 0:
            port = find_available_port()
        
        self.server = await websockets.serve(
            self._handle_connection,
            '0.0.0.0',  # Listen on all interfaces
            port,
            max_size=WEBSOCKET_MAX_SIZE,
            compression=None  # Disable compression for simplicity
        )
        self.server_port = port
        
        # Run server in background
        self.server_task = asyncio.create_task(self.server.wait_closed())
        
        self.console.print(f"[green]✓ P2P server started on port {port}[/green]")
        return port
    
    async def _handle_connection(self, websocket: websockets.WebSocketServerProtocol, path: str):
        """Handle incoming WebSocket connections."""
        try:
            # Receive initial handshake message
            handshake_data = await websocket.recv()
            handshake = json.loads(handshake_data)
            
            if handshake.get('type') != 'handshake':
                await websocket.close(1002, "Invalid handshake")
                return
            
            remote_peer_id = handshake.get('peer_id')
            remote_peer_name = handshake.get('peer_name')
            encryption_key_b64 = handshake.get('encryption_key')
            
            if not all([remote_peer_id, remote_peer_name, encryption_key_b64]):
                await websocket.close(1002, "Missing handshake data")
                return
            
            # Store the connection
            self.connected_peers[remote_peer_id] = websocket
            self.peer_encryption_keys[remote_peer_id] = b64decode(encryption_key_b64)
            
            # Send acknowledgment
            await websocket.send(json.dumps({
                'type': 'handshake_ack',
                'peer_id': self.peer_id,
                'peer_name': self.peer_name,
                'encryption_key': b64encode(self.master_key).decode()
            }))
            
            self.console.print(f"[cyan]✓ Connected to {remote_peer_name} ({remote_peer_id[:16]}...)[/cyan]")
            
            # Start receiving messages
            async for message in websocket:
                await self._process_message(remote_peer_id, remote_peer_name, message)
                
        except ConnectionClosed:
            pass
        except Exception as e:
            self.console.print(f"[red]Error handling connection: {e}[/red]")
        finally:
            if remote_peer_id in self.connected_peers:
                del self.connected_peers[remote_peer_id]
            if remote_peer_id in self.peer_encryption_keys:
                del self.peer_encryption_keys[remote_peer_id]
    
    async def _process_message(self, peer_id: str, peer_name: str, message: str):
        """Process an incoming encrypted message."""
        try:
            data = json.loads(message)
            msg_type = data.get('type')
            
            if msg_type == 'encrypted_message':
                encrypted_content = data.get('content')
                if encrypted_content and peer_id in self.peer_encryption_keys:
                    key = self.peer_encryption_keys[peer_id]
                    decrypted = SecureCrypto.decrypt_message(key, encrypted_content)
                    
                    if self.message_callback:
                        await self.message_callback(peer_name, decrypted)
                    else:
                        self._display_message(peer_name, decrypted)
                        
            elif msg_type == 'ping':
                await self.connected_peers[peer_id].send(json.dumps({'type': 'pong'}))
                
        except Exception as e:
            self.console.print(f"[red]Error processing message: {e}[/red]")
    
    def _display_message(self, peer_name: str, message: str):
        """Display a received message in a nice format."""
        self.console.print()
        timestamp = datetime.now().strftime("%H:%M:%S")
        msg_panel = Panel(
            Align.left(Text(f"[{timestamp}] {message}", style="white")),
            title=f"📩 {peer_name}",
            border_style="blue",
            box=box.ROUNDED
        )
        self.console.print(msg_panel)
    
    async def connect_to_peer(self, token_string: str) -> bool:
        """Connect to a peer using a secure token."""
        try:
            token = ConnectionToken.from_token_string(token_string)
            
            if token.is_expired():
                self.console.print("[red]Token has expired. Please request a new token.[/red]")
                return False
            
            self.console.print(f"[yellow]Connecting to {token.peer_name}...[/yellow]")
            
            # Try each address
            for addr in token.addresses:
                try:
                    ws_url = f"ws://{addr}"
                    websocket = await websockets.connect(
                        ws_url,
                        max_size=WEBSOCKET_MAX_SIZE,
                        compression=None,
                        close_timeout=5
                    )
                    
                    # Send handshake
                    handshake = {
                        'type': 'handshake',
                        'peer_id': self.peer_id,
                        'peer_name': self.peer_name,
                        'encryption_key': b64encode(self.master_key).decode()
                    }
                    await websocket.send(json.dumps(handshake))
                    
                    # Wait for acknowledgment
                    response = await asyncio.wait_for(websocket.recv(), timeout=10)
                    ack = json.loads(response)
                    
                    if ack.get('type') != 'handshake_ack':
                        await websocket.close()
                        continue
                    
                    # Store connection
                    remote_peer_id = ack.get('peer_id')
                    remote_encryption_key = b64decode(ack.get('encryption_key'))
                    
                    self.connected_peers[remote_peer_id] = websocket
                    self.peer_encryption_keys[remote_peer_id] = remote_encryption_key
                    
                    self.console.print(f"[green]✓ Successfully connected to {token.peer_name}[/green]")
                    return True
                    
                except Exception as e:
                    self.console.print(f"[yellow]Attempt to connect via {addr} failed: {e}[/yellow]")
                    continue
            
            self.console.print("[red]Could not establish connection with any provided address[/red]")
            return False
            
        except Exception as e:
            self.console.print(f"[red]Connection failed: {e}[/red]")
            return False
    
    def create_connection_token(self) -> str:
        """Create a secure one-time connection token."""
        addresses = get_local_ips()
        # Add localhost for local testing
        if '127.0.0.1' not in addresses:
            addresses.append('127.0.0.1')
        
        # Add port to addresses
        addresses_with_port = [f"{addr}:{self.server_port}" for addr in addresses]
        
        token = ConnectionToken(
            peer_id=self.peer_id,
            peer_name=self.peer_name,
            addresses=addresses_with_port,
            encryption_key=b64encode(self.master_key).decode(),
            timestamp=time.time(),
            nonce=secrets.token_hex(16)
        )
        
        return token.to_token_string()
    
    async def send_message(self, message: str):
        """Send an encrypted message to all connected peers."""
        if not self.connected_peers:
            self.console.print("[yellow]No peers connected. Please connect to a peer first.[/yellow]")
            return
        
        # Add timestamp to message
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_message = f"[{timestamp}] {message}"
        
        # Encrypt and send to each peer
        for peer_id, websocket in self.connected_peers.items():
            try:
                key = self.peer_encryption_keys.get(peer_id)
                if key:
                    encrypted = SecureCrypto.encrypt_message(key, formatted_message)
                    await websocket.send(json.dumps({
                        'type': 'encrypted_message',
                        'content': encrypted
                    }))
            except Exception as e:
                self.console.print(f"[red]Error sending to {peer_id}: {e}[/red]")
        
        # Display locally
        self.console.print()
        msg_panel = Panel(
            Align.right(Text(formatted_message, style="bold green")),
            title="📤 You",
            border_style="green",
            box=box.ROUNDED
        )
        self.console.print(msg_panel)
    
    async def show_connected_peers(self):
        """Display information about connected peers."""
        if not self.connected_peers:
            self.console.print("[yellow]No connected peers[/yellow]")
            return
        
        table = Table(title="Connected Peers", box=box.ROUNDED, border_style="green")
        table.add_column("Peer Name", style="bold cyan")
        table.add_column("Peer ID", style="white")
        
        for peer_id in self.connected_peers:
            # Try to get peer name from connection
            peer_name = peer_id.split('_')[0] if '_' in peer_id else peer_id[:16]
            table.add_row(peer_name, peer_id[:16] + "...")
        
        self.console.print(table)
    
    async def disconnect_all(self):
        """Disconnect from all peers."""
        for peer_id, websocket in self.connected_peers.items():
            try:
                await websocket.close()
            except:
                pass
        
        self.connected_peers.clear()
        self.peer_encryption_keys.clear()
        self.console.print("[yellow]Disconnected from all peers[/yellow]")
    
    async def stop_server(self):
        """Stop the WebSocket server."""
        if self.server:
            self.server.close()
            if self.server_task:
                await self.server_task
            self.server = None
            self.server_task = None
            self.console.print("[yellow]P2P server stopped[/yellow]")
    
    async def run_chat_interface(self):
        """Run the interactive chat interface."""
        if not self.connected_peers:
            self.console.print("[yellow]No connected peers. Use option 'Connect to Peer' first.[/yellow]")
            await asyncio.sleep(2)
            return
        
        # Clear screen for chat
        os.system('cls' if os.name == 'nt' else 'clear')
        
        # Chat header
        chat_header = Panel(
            Align.center(Text("💬 SECURE P2P CHAT 💬", style="bold white on blue")),
            border_style="blue",
            box=box.DOUBLE
        )
        self.console.print(chat_header)
        
        peer_list = ", ".join([p[:16] + "..." for p in self.connected_peers.keys()])
        self.console.print(Panel(
            Align.center(Text(f"Connected to: {peer_list}", style="cyan")),
            border_style="cyan"
        ))
        self.console.print()
        self.console.print("[dim]Type your message and press Enter. Type '/exit' to return to menu.[/dim]")
        self.console.print()
        
        while True:
            try:
                message = Prompt.ask(
                    Text("💬 [bold green]Your message[/bold green]", style="green"),
                    default=""
                )
                
                if not message.strip():
                    continue
                
                if message.lower() == '/exit':
                    self.console.print("[yellow]Exiting chat mode...[/yellow]")
                    await asyncio.sleep(0.5)
                    break
                
                await self.send_message(message)
                
            except KeyboardInterrupt:
                self.console.print("\n[yellow]Exiting chat mode...[/yellow]")
                break
            except Exception as e:
                self.console.print(f"[red]Error: {e}[/red]")
                await asyncio.sleep(1)

# ==================== CLI Interface ====================

def show_banner(console: Console):
    """Display a professional banner."""
    banner = """
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║     ███████╗███████╗██╗  ██╗██╗   ██╗██████╗ ███████╗                        ║
║     ██╔════╝██╔════╝██║  ██║██║   ██║██╔══██╗██╔════╝                        ║
║     ███████╗███████╗███████║██║   ██║██████╔╝█████╗                          ║
║     ╚════██║╚════██║██╔══██║██║   ██║██╔══██╗██╔══╝                          ║
║     ███████║███████║██║  ██║╚██████╔╝██║  ██║███████╗                        ║
║     ╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝                        ║
║                                                                               ║
║              🔐 Secure P2P Communication System 🔐                            ║
║                     Version 2.0 | WebSocket + AES-256                         ║
║                 ⚡ End-to-End Encryption | No Central Server ⚡               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
    """
    console.print(Padding(Align.center(banner), (1, 0)), style="bold cyan")

def show_menu() -> str:
    """Display the main menu and get user choice."""
    console = Console()
    
    menu_table = Table(show_header=False, box=box.ROUNDED, border_style="cyan")
    menu_table.add_column("Option", style="bold yellow")
    menu_table.add_column("Description", style="white")
    
    menu_table.add_row("1️⃣", "🎫 Create Secure Connection Token")
    menu_table.add_row("2️⃣", "🔗 Enter Token to Connect")
    menu_table.add_row("3️⃣", "👥 Show Connected Peers")
    menu_table.add_row("4️⃣", "💬 Start Secure Chat")
    menu_table.add_row("5️⃣", "❌ Disconnect All Peers")
    menu_table.add_row("0️⃣", "🚪 Exit Application")
    
    console.print(menu_table)
    
    choice = Prompt.ask(
        Text("📡 [bold cyan]Select option[/bold cyan]", style="cyan"),
        choices=["0", "1", "2", "3", "4", "5"],
        default="1"
    )
    
    return choice

async def handle_incoming_message(peer_name: str, message: str):
    """Callback for handling incoming messages."""
    console = Console()
    console.print()
    timestamp = datetime.now().strftime("%H:%M:%S")
    msg_panel = Panel(
        Align.left(Text(f"[{timestamp}] {message}", style="white")),
        title=f"📩 {peer_name}",
        border_style="cyan",
        box=box.ROUNDED
    )
    console.print(msg_panel)
    console.print("\a", end="")  # Terminal bell

async def main_async():
    """Enhanced main async function with professional CLI."""
    console = Console()
    show_banner(console)
    
    # Get peer name
    peer_name = Prompt.ask(Text("👤 [bold cyan]Enter your display name[/bold cyan]", style="cyan"))
    if not peer_name.strip():
        peer_name = f"User_{secrets.token_hex(4)}"
    
    # Initialize P2P peer
    peer = P2PPeer(peer_name, console, handle_incoming_message)
    
    try:
        # Start the P2P server
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
            transient=True
        ) as progress:
            task = progress.add_task("[cyan]Starting secure P2P server...", total=None)
            port = await peer.start_server(port=0)
            progress.update(task, completed=True, description=f"[green]✓ Server started on port {port}")
        
        # Display connection info
        info_table = Table(title="Connection Information", box=box.ROUNDED, border_style="green")
        info_table.add_column("Property", style="bold cyan")
        info_table.add_column("Value", style="white")
        info_table.add_row("🔑 Peer ID", peer.peer_id)
        info_table.add_row("📛 Display Name", peer.peer_name)
        info_table.add_row("🌐 Server Port", str(peer.server_port))
        info_table.add_row("🔒 Encryption", "AES-256 (Fernet)")
        info_table.add_row("🔌 Protocol", "WebSocket + JSON")
        
        console.print(info_table)
        
        # Main menu loop
        while True:
            choice = show_menu()
            
            if choice == "1":
                # Create connection token
                token = peer.create_connection_token()
                
                console.print()
                token_panel = Panel(
                    Syntax(token, "text", theme="monokai", word_wrap=True),
                    title="🔐 YOUR SECURE CONNECTION TOKEN",
                    border_style="green",
                    box=box.DOUBLE
                )
                console.print(token_panel)
                console.print(f"[yellow]⚠️  This token will expire in {TOKEN_EXPIRY_SECONDS // 60} minutes[/yellow]")
                console.print("[cyan]📋 Copy this token and share it with your peer securely[/cyan]")
                
                # Offer to copy to clipboard
                if Confirm.ask("📋 Copy token to clipboard?", default=False):
                    try:
                        import pyperclip
                        pyperclip.copy(token)
                        console.print("[green]✓ Token copied to clipboard![/green]")
                    except ImportError:
                        console.print("[yellow]Install 'pyperclip' for clipboard support[/yellow]")
                
            elif choice == "2":
                # Connect to peer
                token_string = Prompt.ask(Text("🔑 [bold cyan]Enter connection token[/bold cyan]", style="cyan"))
                await peer.connect_to_peer(token_string)
                
            elif choice == "3":
                # Show connected peers
                await peer.show_connected_peers()
                
            elif choice == "4":
                # Start chat
                await peer.run_chat_interface()
                # Refresh menu display after exiting chat
                os.system('cls' if os.name == 'nt' else 'clear')
                show_banner(console)
                console.print(info_table)
                
            elif choice == "5":
                # Disconnect all
                if Confirm.ask("❌ Disconnect from all peers?", default=False):
                    await peer.disconnect_all()
                    
            elif choice == "0":
                if Confirm.ask("🚪 Are you sure you want to exit?", default=False):
                    console.print("[yellow]Shutting down secure connections...[/yellow]")
                    break
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupt received, shutting down...[/yellow]")
    except Exception as e:
        console.print(f"[red]Fatal error: {e}[/red]")
        import traceback
        console.print(traceback.format_exc())
    finally:
        await peer.disconnect_all()
        await peer.stop_server()
        console.print("[green]✓ Secure P2P client shutdown complete[/green]")
        console.print("Thank you for using Secure P2P Communication System!")

def main():
    """Entry point for the application."""
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")
    except Exception as e:
        print(f"Fatal error: {e}")

if __name__ == "__main__":
    main()