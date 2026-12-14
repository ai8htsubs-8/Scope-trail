import argparse
from modules.recon import basic_recon

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ScopeTrail Basic Recon Module")
    parser.add_argument("target", help="Target domain (e.g., example.com)")
    args = parser.parse_args()

    basic_recon.run_basic_recon(args.target)
