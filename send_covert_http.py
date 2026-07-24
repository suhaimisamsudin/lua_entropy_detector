import os
from scapy.all import IP, TCP, Raw, wrpcap

def generate_covert_http_pcap():
    target_ip = "172.28.240.1"
    target_port = 80  # Standard HTTP Port
    src_port = 54321

    # --- PACKET 1: Mock standard TCP Handshake to wake up the HTTP parser ---
    # Syn -> SynAck -> Ack
    syn = IP(dst=target_ip)/TCP(sport=src_port, dport=target_port, seq=1000, flags="S")
    syn_ack = IP(src=target_ip, dst=target_ip)/TCP(sport=target_port, dport=src_port, seq=2000, ack=1001, flags="SA")
    ack = IP(dst=target_ip)/TCP(sport=src_port, dport=target_port, seq=1001, ack=2001, flags="A")

    # --- PACKET 2: Malicious HTTP Request with Anomalous User-Agent ---
    # Generate 16 completely random bytes and convert to hex to mimic an encrypted token
    encrypted_c2_token = os.urandom(16).hex()
    
    # Standard HTTP layout with the high-entropy string stuffed inside the User-Agent field
    http_payload = (
        f"GET /index.html HTTP/1.1\r\n"
        f"Host: benign-website.com\r\n"
        f"User-Agent: {encrypted_c2_token}\r\n"
        f"Accept: */*\r\n\r\n"
    ).encode('utf-8')

    http_packet = IP(dst=target_ip)/TCP(sport=src_port, dport=target_port, seq=1001, ack=2001, flags="PA")/Raw(load=http_payload)

    # --- PACKET 3: Clean connection teardown (FIN-ACK) ---
    fin = IP(dst=target_ip)/TCP(sport=src_port, dport=target_port, seq=1001 + len(http_payload), ack=2001, flags="FA")

    # Compile the packets sequentially and write directly to an offline pcap log
    pcap_filename = "http_anomaly_test.pcap"
    wrpcap(pcap_filename, [syn, syn_ack, ack, http_packet, fin])
    print(f"[+] Successfully generated and saved '{pcap_filename}' headlessly!")

if __name__ == "__main__":
    generate_covert_http_pcap()
