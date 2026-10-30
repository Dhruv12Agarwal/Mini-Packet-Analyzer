import struct

def parse_udp(udp_segment,payload_length=None,frag=False):
    if(len(udp_segment) < 8):
        raise ValueError("UDP segment is too small")
    src_port, dest_port, length, checksum = struct.unpack("!HHHH", udp_segment[:8])
    if length<8:
        raise ValueError("Invalid UDP length")
    if payload_length is None:
        payload_length = len(udp_segment)
    if len(udp_segment)>payload_length:
        raise ValueError("UDP segment length exceeds payload length")
    if not frag and length>payload_length:
        raise ValueError("UDP exceeds payload length")
    new_payload_length=length-8
    payload_end=min(len(udp_segment),8+new_payload_length)
    payload=udp_segment[8:payload_end]
    captured_payload_length=len(payload)
    is_truncated=len(udp_segment)<length

    return{
        "src_port": src_port,
        "dest_port": dest_port,
        "length": length,
        "checksum": checksum,
        "payload": payload,
        "payload_length": new_payload_length,
        "captured_payload_length": captured_payload_length,
        "is_truncated": is_truncated
    }
