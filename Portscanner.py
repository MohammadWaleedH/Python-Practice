import socket
from concurrent.futures import ThreadPoolExecutor

target = input("Enter target IP: ")
ports = range(1, 1025)             # Scan common ports

def scan_port(port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((target, port))
        
        if result == 0:
            print(f"[OPEN] Port {port}")
        
        sock.close()
    except:
        pass

print(f"[*] Scanning {target}...\n")

with ThreadPoolExecutor(max_workers=100) as executor:
    executor.map(scan_port, ports)

print("\n[+] Scan complete")
