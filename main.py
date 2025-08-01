import argparse
from scapy.all import IP, TCP, sr1, conf
from datetime import datetime

# Top ports based on frequency
TOP_PORTS = [
    80, 443, 21, 22, 25, 23, 110, 445, 135, 139, 143, 53, 3306, 3389, 8080,
    1723, 111, 995, 993, 5900, 1025, 465, 587, 8888, 554, 179, 5000, 113, 1352,
    8000, 2000, 5631, 81, 6001, 1521, 1026, 1027, 1028, 1029, 1110, 1720, 5901,
    49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160
][:50]  # Ensure only top 50 max

conf.verb = 0  # Silence scapy output

def stealth_scan(host, ports):
    open_ports = []
    for port in ports:
        pkt = IP(dst=host)/TCP(dport=port, flags="S")
        response = sr1(pkt, timeout=1)
        if response and response.haslayer(TCP) and response[TCP].flags == 0x12:
            open_ports.append(port)
            # Send RST to close connection politely
            sr1(IP(dst=host)/TCP(dport=port, flags="R"), timeout=1)
    return open_ports

def main():
    parser = argparse.ArgumentParser(description="Stealthy Port Scanner")
    parser.add_argument("-h", dest="host", help="Target host (IP or domain)", required=True)
    parser.add_argument("-p", dest="port", type=int, help="Single port to scan")
    parser.add_argument("-r", dest="top_n", type=int, choices=range(10, 51), help="Scan top N ports (10–50)")
    parser.add_argument("-w", dest="outfile", help="Output file to write results")

    args = parser.parse_args()
    host = args.host

    if args.top_n:
        ports_to_scan = TOP_PORTS[:args.top_n]
    elif args.port:
        ports_to_scan = [args.port]
    else:
        # Default to top 1000 (here: simulated with 1000 common ports)
        ports_to_scan = list(range(1, 1001))

    print(f"Scanning {host} on ports: {ports_to_scan[:10]}{'...' if len(ports_to_scan) > 10 else ''}")
    start_time = datetime.now()
    open_ports = stealth_scan(host, ports_to_scan)
    end_time = datetime.now()
    
    report = f"Scan report for {host}\nOpen ports: {open_ports}\nDuration: {end_time - start_time}\n"

    if args.outfile:
        with open(args.outfile, "w") as f:
            f.write(report)
        print(f"[+] Results written to {args.outfile}")
    else:
        print(report)

if __name__ == "__main__":
    main()
