#!/usr/bin/env python3
"""Count only ICMP echo headers for one explicit interface/target; no payload output."""
import argparse
from collections import Counter
import json
import select
import socket
import struct
import subprocess
import time

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--target', required=True)
    args = parser.parse_args()
    socket.inet_aton(args.target)
    counts, paths = Counter(), {}
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sock:
        sock.setblocking(False)
        process = subprocess.Popen(['ping', '-n', '-I', args.interface, '-c', '20', '-i', '0.2', '-W', '1', args.target], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        started = time.monotonic()
        while time.monotonic() - started < 9:
            if select.select([sock], [], [], .1)[0]:
                packet, address = sock.recvfrom(96)
                if len(packet) < 42 or packet[12:14] != b'\x08\x00' or packet[23] != 1:
                    continue
                source, target = socket.inet_ntoa(packet[26:30]), socket.inet_ntoa(packet[30:34])
                if args.target not in (source, target):
                    continue
                offset = 14 + (packet[14] & 15) * 4
                if len(packet) < offset + 8 or packet[offset] not in (0, 8):
                    continue
                kind, _, _, identifier, sequence = struct.unpack('!BBHHH', packet[offset:offset+8])
                direction = 'outgoing' if address[2] == socket.PACKET_OUTGOING else 'incoming'
                counts[(address[0], direction, kind)] += 1
                key = str(identifier) + ':' + str(sequence)
                paths.setdefault(key, []).append({'interface': address[0], 'direction': direction, 'type': 'reply' if kind == 0 else 'request', 'source': source, 'target': target})
            if process.poll() is not None:
                break
        if process.poll() is None:
            process.terminate()
        stdout, stderr = process.communicate(timeout=3)
    print(json.dumps({'interface': args.interface, 'target': args.target, 'durationSeconds': round(time.monotonic()-started, 2),
                      'headerCounts': [{'interface': k[0], 'direction': k[1], 'icmpType': k[2], 'count': v} for k,v in counts.items()],
                      'echoPaths': paths, 'pingSummary': '\n'.join(stdout.splitlines()[-4:]), 'stderr': stderr,
                      'payloadRecorded': False}, indent=2))

if __name__ == '__main__':
    main()
