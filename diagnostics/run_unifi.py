#!/usr/bin/env python3
"""Load the protected RFID01 configuration and run the read-only UniFi client."""
import json
import os
from pathlib import Path
import sys

def run():
    config_path = Path('/etc/javc/unifi-diagnostics/config.json')
    try:
        config = json.loads(config_path.read_text())
        key = Path(config['keyFile']).read_text().strip()
        if not key:
            raise ValueError('empty key')
        os.environ['UNIFI_API_BASE'] = config['apiBase']
        os.environ['UNIFI_API_KEY'] = key
        os.environ['UNIFI_CA_FILE'] = config['caFile']
        os.environ['UNIFI_PRIVATE_CA_COMPAT'] = '1' if config.get('privateCaCompatibility', False) else '0'
    except (OSError, KeyError, ValueError):
        print(json.dumps({'ready': False, 'error': 'Protected UniFi credential/configuration is not ready'}), file=sys.stderr)
        return 1
    from unifi_diagnostics import main
    return main()

if __name__ == '__main__':
    sys.exit(run())
