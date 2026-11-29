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
        ca_file = config.get('caFile')
        if ca_file is not None and (not isinstance(ca_file, str) or not ca_file.strip()):
            raise ValueError('invalid CA file')
        os.environ['UNIFI_API_BASE'] = config['apiBase']
        os.environ['UNIFI_API_KEY'] = key
        if ca_file is None:
            os.environ.pop('UNIFI_CA_FILE', None)
        else:
            os.environ['UNIFI_CA_FILE'] = ca_file
        os.environ['UNIFI_PRIVATE_CA_COMPAT'] = '1' if config.get('privateCaCompatibility', False) else '0'
    except (OSError, KeyError, TypeError, ValueError):
        print(json.dumps({'ready': False, 'error': 'Protected UniFi credential/configuration is not ready'}), file=sys.stderr)
        return 1
    from unifi_diagnostics import main
    return main()

if __name__ == '__main__':
    sys.exit(run())

