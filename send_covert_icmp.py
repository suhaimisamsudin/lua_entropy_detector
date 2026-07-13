import os
import time
from scapy.all import IP, ICMP, Raw, send

def simulate_covert_channels():
    target_ip = "172.28.240.1"  # Update with your vEthernet IP

    # Packet 1: Normal, Predictable ICMP Packet (Low Entropy)
    normal_payload = b"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz"
    normal_packet = IP(dst=target_ip) / ICMP(type=8) / Raw(load=normal_payload)
    
    print("Sending standard benign ICMP ping (Low Entropy)...")
    send(normal_packet, verbose=False)
    time.sleep(2)

    # Packet 2: Malicious Covert Channel Packet (High Entropy / Encrypted Stolen Data)
    # os.urandom(52) generates 52 completely random bytes, mimicking encryption
    encrypted_payload = os.urandom(52)
    malicious_packet = IP(dst=target_ip) / ICMP(type=8) / Raw(load=encrypted_payload)
    
    print("Sending malicious exfiltration ICMP ping (High Entropy)...")
    send(malicious_packet, verbose=False)

if __name__ == "__main__":
    simulate_covert_channels()

