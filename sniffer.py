# Simple TCP/IP Packet Sniffer (Beginner Friendly)
# Captures and prints basic info about network packets

import socket
import struct
protocol_names = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}

# Create a raw socket and bind it to the public interface
# Note: On Windows, you may need to run as administrator
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
s.bind((socket.gethostbyname(socket.gethostname()), 0))

# Include IP headers
s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

# Enable promiscuous mode (Windows only)
s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

print("Simple Packet Sniffer - Press Ctrl+C to stop")

packet_count = 0

try:
    while True:
        packet, addr = s.recvfrom(65565)
        packet_count += 1
        # Unpack the IP header (first 20 bytes)
        ip_header = packet[0:20]
        iph = struct.unpack('!BBHHHBBH4s4s', ip_header)
        version_ihl = iph[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0xF
        ttl = iph[5]
        protocol = iph[6]
        src_addr = socket.inet_ntoa(iph[8])
        dst_addr = socket.inet_ntoa(iph[9])

        proto_name = protocol_names.get(protocol, str(protocol))
        print(f"Packet #{packet_count}: Version={version}, HeaderLen={ihl*4}, TTL={ttl}, Protocol={proto_name}, Src={src_addr}, Dst={dst_addr}")
        # Filter example: Show only DNS (UDP port 53)
        if protocol == 17:  # UDP
            udp_header = packet[ihl*4:ihl*4+8]
            udph = struct.unpack('!HHHH', udp_header)
            src_port = udph[0]
            dst_port = udph[1]
            if src_port == 53 or dst_port == 53:
                print(f"  DNS Query: SrcPort={src_port}, DstPort={dst_port}")
except KeyboardInterrupt:
    print("\nSniffer stopped.")
    # Disable promiscuous mode
    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
    s.close()
