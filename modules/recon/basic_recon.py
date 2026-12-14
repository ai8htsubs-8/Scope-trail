import socket
import whois

def perform_dns_lookup(domain):
    try:
        ip = socket.gethostbyname(domain)
        return f"DNS Lookup: {domain} → {ip}"
    except Exception as e:
        return f"DNS Lookup failed: {e}"

def perform_whois_lookup(domain):
    try:
        whois_data = whois.whois(domain)
        return f"WHOIS Lookup:\n{whois_data}"
    except Exception as e:
        return f"WHOIS Lookup failed: {e}"

def run_basic_recon(domain):
    print("=== Basic Recon Report ===")
    print(perform_dns_lookup(domain))
    print()
    print(perform_whois_lookup(domain))
