import sys
import os
from scapy.all import IP, ICMP, Raw, send

def send_file_over_icmp():
    # 1. Ensure the user provided a file argument
    if len(sys.argv) < 2:
        print("Usage: python send_file_icmp.py <path_to_file>")
        sys.exit(1)

    file_path = sys.argv[1]
    
    # Verify the target file exists
    if not os.path.exists(file_path):
        print(f"Error: File '{file_path}' not found.")
        sys.exit(1)

    # 2. Configuration
    target_ip = "127.0.0.1"  # Replace with your Windows vEthernet IP if testing cross-platform

    print(f"Reading file '{file_path}' in binary mode...")
    with open(file_path, "rb") as f:
        file_bytes = f.read()

    # 3. Encapsulate and build the network payload
    # To mimic the exact attack profile you uncovered, we prepend a mock HTTP POST header
    mock_http_header = (
        f"POST /s HTTP/1.1\r\n"
        f"User-Agent: python-requests/2.32.3\r\n"
        f"Content-Length: {len(file_bytes)}\r\n"
        f"Content-Type: image/jpeg\r\n\r\n"
    ).encode('utf-8')

    # Combine the text header metadata and the raw file data
    full_payload = mock_http_header + file_bytes

    # 4. Construct Layer-3 IP and Layer-4 ICMP Layers
    # type=8 represents an ICMP Echo Request (Ping)
    packet = IP(dst=target_ip) / ICMP(type=8) / Raw(load=full_payload)

    # 5. Inject the forged frame into the network interface
    print(f"Injecting file data ({len(full_payload)} total bytes) into ICMP transport channel...")
    send(packet, verbose=False)
    print("[+] Transmission complete! Check your analytics engine.")

if __name__ == "__main__":
    send_file_over_icmp()

