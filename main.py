#!/usr/bin/env python3
"""
Network Packet Analyzer for Raspberry Pi
Monitors network traffic and shows which IP addresses are browsing which websites
with a live-updating UI showing visit counts
Supports monitoring all devices on the network
"""

from scapy.all import sniff, DNS, DNSQR, DNSRR, IP, TCP, conf
from collections import defaultdict
from datetime import datetime
import argparse
import sys
import os
import threading
import time
import subprocess

class NetworkMonitor:
    def __init__(self, interface=None, promiscuous=True):
        self.interface = interface
        self.promiscuous = promiscuous
        self.ip_to_domains = defaultdict(lambda: defaultdict(int))  # IP -> {domain: count}
        self.dns_cache = {}  # Maps domain to IP
        self.lock = threading.Lock()
        self.last_update = time.time()
        self.update_interval = 1.0  # Update display every 1 second
        
    def enable_promiscuous_mode(self):
        """Enable promiscuous mode on the network interface"""
        if not self.interface:
            print("⚠️  Warning: No interface specified. Using default interface.")
            print("   For better results, specify interface with -i flag\n")
            return
        
        try:
            # Enable promiscuous mode using ifconfig
            subprocess.run(['ifconfig', self.interface, 'promisc'], 
                         check=True, capture_output=True)
            print(f"✅ Promiscuous mode enabled on {self.interface}")
        except subprocess.CalledProcessError:
            print(f"⚠️  Warning: Could not enable promiscuous mode on {self.interface}")
            print("   You may not see traffic from other devices.")
        except FileNotFoundError:
            # Try with ip command if ifconfig is not available
            try:
                subprocess.run(['ip', 'link', 'set', self.interface, 'promisc', 'on'],
                             check=True, capture_output=True)
                print(f"✅ Promiscuous mode enabled on {self.interface}")
            except:
                print(f"⚠️  Warning: Could not enable promiscuous mode on {self.interface}")
    
    def disable_promiscuous_mode(self):
        """Disable promiscuous mode on the network interface"""
        if not self.interface:
            return
            
        try:
            subprocess.run(['ifconfig', self.interface, '-promisc'],
                         check=True, capture_output=True)
        except:
            try:
                subprocess.run(['ip', 'link', 'set', self.interface, 'promisc', 'off'],
                             check=True, capture_output=True)
            except:
                pass
        
    def process_packet(self, packet):
        try:
            # Process DNS queries
            if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                self.process_dns_query(packet)
            
            # Process DNS responses
            if packet.haslayer(DNS) and packet.haslayer(DNSRR):
                self.process_dns_response(packet)
                
            # Process HTTP/HTTPS traffic
            if packet.haslayer(TCP) and packet.haslayer(IP):
                self.process_tcp_packet(packet)
                
        except Exception as e:
            pass  # Silently ignore malformed packets
    
    def process_dns_query(self, packet):
        """Process DNS query packets"""
        if packet[DNS].qr == 0:  # Query
            src_ip = packet[IP].src
            query_name = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
            
            if query_name and not query_name.startswith('_'):
                with self.lock:
                    self.ip_to_domains[src_ip][query_name] += 1
                self.trigger_display_update()
    
    def process_dns_response(self, packet):
        """Process DNS response packets and cache IP to domain mappings"""
        if packet[DNS].qr == 1:  # Response
            query_name = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
            
            # Extract resolved IP addresses
            for i in range(packet[DNS].ancount):
                if packet[DNS].an[i].type == 1:  # A record
                    resolved_ip = packet[DNS].an[i].rdata
                    with self.lock:
                        self.dns_cache[resolved_ip] = query_name
    
    def process_tcp_packet(self, packet):
        """Process TCP packets to identify connections to known domains"""
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        dst_port = packet[TCP].dport
        
        # Check if destination IP was resolved via DNS
        if dst_ip in self.dns_cache:
            domain = self.dns_cache[dst_ip]
            
            # Only count for common web ports
            if dst_port in [80, 443, 8080, 8443]:
                with self.lock:
                    self.ip_to_domains[src_ip][domain] += 1
                self.trigger_display_update()
    
    def trigger_display_update(self):
        """Update display if enough time has passed"""
        current_time = time.time()
        if current_time - self.last_update >= self.update_interval:
            self.last_update = current_time
            self.display_ui()
    
    def clear_screen(self):
        """Clear the terminal screen"""
        os.system('clear' if os.name == 'posix' else 'cls')
    
    def display_ui(self):
        """Display the live-updating UI"""
        self.clear_screen()
        
        # Header
        print("╔" + "═" * 78 + "╗")
        print("║" + " Network Packet Analyzer - Live Monitor".center(78) + "║")
        print("╠" + "═" * 78 + "╣")
        print("║ " + f"Interface: {self.interface if self.interface else 'default'}".ljust(77) + "║")
        print("║ " + f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}".ljust(77) + "║")
        print("║ " + "Press Ctrl+C to stop".ljust(77) + "║")
        print("╚" + "═" * 78 + "╝")
        print()
        
        with self.lock:
            if not self.ip_to_domains:
                print("Waiting for network traffic...")
                return
            
            # Display each IP and its domains
            for ip in sorted(self.ip_to_domains.keys()):
                domains = self.ip_to_domains[ip]
                total_requests = sum(domains.values())
                
                print("┌" + "─" * 78 + "┐")
                print(f"│ 🖥️  {ip:<20} Total Requests: {total_requests:<30} │")
                print("├" + "─" * 78 + "┤")
                
                # Sort domains by count (most visited first)
                sorted_domains = sorted(domains.items(), key=lambda x: x[1], reverse=True)
                
                for domain, count in sorted_domains:
                    # Truncate domain if too long
                    display_domain = domain[:60] + "..." if len(domain) > 60 else domain
                    count_str = f"x{count}" if count > 1 else "x1"
                    
                    print(f"│   • {display_domain:<60} {count_str:>10} │")
                
                print("└" + "─" * 78 + "┘")
                print()
    
    def start(self, packet_count=0):
        """Start monitoring network traffic"""
        self.clear_screen()
        print("╔" + "═" * 78 + "╗")
        print("║" + " Network Packet Analyzer".center(78) + "║")
        print("╚" + "═" * 78 + "╝")
        print("\n 🔧 Initializing...")
        
        # Enable promiscuous mode
        if self.promiscuous:
            self.enable_promiscuous_mode()
        
        print(" Starting packet capture...")
        print(" This may take a few moments...\n")
        
        time.sleep(2)  # Brief pause before starting
        
        try:
            # Display initial UI
            self.display_ui()
            
            # Sniff packets with promiscuous mode
            # Filter for DNS (port 53) and common web traffic (80, 443)
            sniff(
                iface=self.interface,
                filter="port 53 or port 80 or port 443",
                prn=self.process_packet,
                store=False,
                count=packet_count,
                promisc=self.promiscuous  # Enable promiscuous mode in scapy
            )
        except KeyboardInterrupt:
            if self.promiscuous:
                self.disable_promiscuous_mode()
            self.clear_screen()
            self.display_final_summary()
        except PermissionError:
            if self.promiscuous:
                self.disable_promiscuous_mode()
            self.clear_screen()
            print("\n❌ Error: This script requires root/sudo privileges to capture packets.")
            print("   Please run with: sudo python3 network_monitor.py\n")
            sys.exit(1)
        except Exception as e:
            if self.promiscuous:
                self.disable_promiscuous_mode()
            self.clear_screen()
            print(f"\n❌ Error: {e}\n")
            sys.exit(1)
    
    def display_final_summary(self):
        """Display final summary when stopping"""
        print("\n" + "╔" + "═" * 78 + "╗")
        print("║" + " Final Summary".center(78) + "║")
        print("╚" + "═" * 78 + "╝")
        print()
        
        with self.lock:
            if not self.ip_to_domains:
                print("No data collected.")
                return
            
            total_ips = len(self.ip_to_domains)
            total_domains = sum(len(domains) for domains in self.ip_to_domains.values())
            total_requests = sum(sum(domains.values()) for domains in self.ip_to_domains.values())
            
            print(f"📊 Statistics:")
            print(f"   • Total IPs monitored: {total_ips}")
            print(f"   • Unique domains accessed: {total_domains}")
            print(f"   • Total requests captured: {total_requests}")
            print()
            
            # Display each IP and its domains
            for ip in sorted(self.ip_to_domains.keys()):
                domains = self.ip_to_domains[ip]
                ip_total = sum(domains.values())
                
                print("┌" + "─" * 78 + "┐")
                print(f"│ 🖥️  {ip:<20} Total: {ip_total} requests{' ' * 33} │")
                print("├" + "─" * 78 + "┤")
                
                # Sort domains by count
                sorted_domains = sorted(domains.items(), key=lambda x: x[1], reverse=True)
                
                for domain, count in sorted_domains:
                    display_domain = domain[:60] + "..." if len(domain) > 60 else domain
                    count_str = f"x{count}"
                    print(f"│   • {display_domain:<60} {count_str:>10} │")
                
                print("└" + "─" * 78 + "┘")
                print()


def main():
    parser = argparse.ArgumentParser(
        description='Network Packet Analyzer - Monitor which IPs access which websites',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 network_monitor.py -i wlan0
  sudo python3 network_monitor.py -i eth0
  sudo python3 network_monitor.py -i wlan0 -n 1000
  
Note: This script requires root/sudo privileges and works best when:
  1. Your Raspberry Pi is configured as a WiFi access point, OR
  2. Your switch supports port mirroring, OR
  3. You use a network hub instead of a switch
        """
    )
    
    parser.add_argument(
        '-i', '--interface',
        help='Network interface to monitor (e.g., eth0, wlan0). REQUIRED for seeing other devices.',
        required=True
    )
    
    parser.add_argument(
        '-n', '--count',
        help='Number of packets to capture (0 = unlimited)',
        type=int,
        default=0
    )
    
    parser.add_argument(
        '--no-promisc',
        help='Disable promiscuous mode (not recommended)',
        action='store_true'
    )
    
    args = parser.parse_args()
    
    # Create and start monitor
    monitor = NetworkMonitor(
        interface=args.interface,
        promiscuous=not args.no_promisc
    )
    monitor.start(packet_count=args.count)


if __name__ == '__main__':
    main()
