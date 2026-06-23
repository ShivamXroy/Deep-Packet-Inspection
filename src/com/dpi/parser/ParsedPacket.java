package com.dpi.parser;

/** All protocol fields extracted from a raw packet in human-readable form */
public class ParsedPacket {
    // Timestamps
    public long   timestampSec;
    public long   timestampUsec;

    // Ethernet
    public String srcMac;
    public String destMac;
    public int    etherType;    // 0x0800 = IPv4

    // IP
    public boolean hasIp   = false;
    public int     ipVersion;
    public String  srcIp;
    public String  destIp;
    public int     protocol;   // 6=TCP, 17=UDP
    public int     ttl;

    // Transport
    public boolean hasTcp  = false;
    public boolean hasUdp  = false;
    public int     srcPort;
    public int     destPort;

    // TCP specific
    public int  tcpFlags;
    public long seqNumber;
    public long ackNumber;

    // Payload
    public int    payloadLength;
    public int    payloadOffset; // offset into RawPacket.data

    /** Clear every field before this object is used for another packet. */
    public void reset() {
        timestampSec = 0;
        timestampUsec = 0;

        srcMac = null;
        destMac = null;
        etherType = 0;

        hasIp = false;
        ipVersion = 0;
        srcIp = null;
        destIp = null;
        protocol = 0;
        ttl = 0;

        hasTcp = false;
        hasUdp = false;
        srcPort = 0;
        destPort = 0;

        tcpFlags = 0;
        seqNumber = 0;
        ackNumber = 0;

        payloadLength = 0;
        payloadOffset = 0;
    }
}
