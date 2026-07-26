from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

def process_packet(packet):

    if packet.haslayer(IP):

        print("=" * 60)

        print("Source IP :", packet[IP].src)
        print("Destination IP :", packet[IP].dst)

        if packet.haslayer(TCP):
            print("Protocol : TCP")
            print("Source Port :", packet[TCP].sport)
            print("Destination Port :", packet[TCP].dport)

        elif packet.haslayer(UDP):
            print("Protocol : UDP")
            print("Source Port :", packet[UDP].sport)
            print("Destination Port :", packet[UDP].dport)

        elif packet.haslayer(ICMP):
            print("Protocol : ICMP")

        else:
            print("Protocol : Other")

        if packet.haslayer(Raw):
            print("Payload :")
            print(packet[Raw].load)

print("Network Sniffer Started...")
print("Press Ctrl + C to Stop")

sniff(prn=process_packet, store=False)