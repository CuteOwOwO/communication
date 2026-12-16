"""Copy a PktMon Wi-Fi capture with the correct IEEE 802.11 link type.

Some PktMon conversions label raw Wi-Fi frames as Ethernet. This changes only
the pcapng interface link type in a new file, after checking every packet.
"""

import argparse
import struct
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    data = bytearray(args.source.read_bytes())
    if data[:4] != bytes.fromhex("0a0d0d0a") or data[8:12] != bytes.fromhex("4d3c2b1a"):
        raise SystemExit("Expected a little-endian pcapng file")
    position = 0
    interface_positions = []
    packet_count = 0
    while position + 12 <= len(data):
        block_type, block_length = struct.unpack_from("<II", data, position)
        if block_length < 12 or position + block_length > len(data):
            raise SystemExit(f"Invalid block at byte {position}")
        if struct.unpack_from("<I", data, position + block_length - 4)[0] != block_length:
            raise SystemExit(f"Invalid block trailer at byte {position}")
        if block_type == 1:
            interface_positions.append(position)
        elif block_type == 6:
            interface_id = struct.unpack_from("<I", data, position + 8)[0]
            captured_length = struct.unpack_from("<I", data, position + 20)[0]
            frame = data[position + 28:position + 28 + captured_length]
            if interface_id != 0 or len(frame) < 32:
                raise SystemExit("Capture has multiple interfaces or short packets; no conversion made")
            if frame[0] != 0x08 or frame[24:27] != bytes.fromhex("aaaa03"):
                raise SystemExit("Packets do not all look like IEEE 802.11 data frames; no conversion made")
            packet_count += 1
        position += block_length
    if position != len(data) or len(interface_positions) != 1 or packet_count == 0:
        raise SystemExit("Expected one complete pcapng section and one populated interface")
    interface_position = interface_positions[0]
    current_link_type = struct.unpack_from("<H", data, interface_position + 8)[0]
    if current_link_type != 1:
        raise SystemExit(f"Expected Ethernet link type 1; found {current_link_type}")
    struct.pack_into("<H", data, interface_position + 8, 105)
    args.destination.write_bytes(data)
    print(f"Wrote {args.destination} with IEEE 802.11 link type (105); {packet_count} packets")


if __name__ == "__main__":
    main()
