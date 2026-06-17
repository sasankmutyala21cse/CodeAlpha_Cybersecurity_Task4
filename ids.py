from scapy.all import sniff, TCP, IP

def detect_intrusion(packet):
    if packet.haslayer(IP):
        ip = packet[IP]

        # Detect suspicious port scanning
        if packet.haslayer(TCP):
            tcp = packet[TCP]

            if tcp.flags == "S":  # SYN packet
                print(f"[ALERT] Possible Scan from {ip.src} → Port {tcp.dport}")

def main():
    print("Starting IDS...")
    sniff(prn=detect_intrusion, store=False)

main()