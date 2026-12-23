/**
 * @file        pcap-udp.h
 * @copyright   Copyright (c) 2026 LTN Global,Inc. All Rights Reserved.
 * @brief       Find the UDP payload in packets captured with pcap, without ever reading
 *              more than was captured.
 */

#ifndef PCAP_UDP_H
#define PCAP_UDP_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PCAP_UDP_ETHERNET_HEADER_BYTES 14
#define PCAP_UDP_LOOPBACK_HEADER_BYTES 4
#define PCAP_UDP_IP_HEADER_BYTES 20
#define PCAP_UDP_HEADER_BYTES 8
#define PCAP_UDP_RTP_HEADER_BYTES 12

struct pcap_udp_s
{
	const uint8_t *ip;      /* IP header */
	const uint8_t *udp;     /* UDP header */
	int udpLength;          /* What the UDP header claims, including the header. Never use it for reads. */

	const uint8_t *data;    /* Everything captured after the UDP header */
	int dataBytes;

	const uint8_t *payload; /* The same, without any RTP header */
	int payloadBytes;       /* Can be zero, or negative if a RTP header was cut short */
};

/**
 * @brief       Parse a captured IPv4/UDP packet.
 *              Network interfaces give us an ethernet header first. On MacOS, loopback gives us
 *              a 4 byte 02 00 00 00 header instead. They can't be confused: byte 13 is 0x00
 *              for ethernet, and 0x11 (UDP) for loopback.
 * @param[in]   const uint8_t *pkt - packet, from the pcap callback
 * @param[in]   int capturedBytes - bytes present in pkt. This is caplen from the pcap header, NOT len.
 *              len is the size on the wire, and can be larger.
 * @param[out]  struct pcap_udp_s *u - result
 * @return      0 - Success, else < 0 when the packet isn't IPv4/UDP, or its headers are incomplete.
 */
static inline int pcap_udp_parse(const uint8_t *pkt, int capturedBytes, struct pcap_udp_s *u)
{
	static const uint8_t loopback[PCAP_UDP_LOOPBACK_HEADER_BYTES] = { 0x02, 0x00, 0x00, 0x00 };
	int offset;

	if (capturedBytes >= PCAP_UDP_ETHERNET_HEADER_BYTES && pkt[12] == 0x08 && pkt[13] == 0x00)
		offset = PCAP_UDP_ETHERNET_HEADER_BYTES;
	else
	if (capturedBytes >= PCAP_UDP_LOOPBACK_HEADER_BYTES && memcmp(pkt, loopback, sizeof(loopback)) == 0)
		offset = PCAP_UDP_LOOPBACK_HEADER_BYTES;
	else
		return -1;

	const int headers = offset + PCAP_UDP_IP_HEADER_BYTES + PCAP_UDP_HEADER_BYTES;
	if (capturedBytes < headers)
		return -1;

	u->ip = pkt + offset;
	if (u->ip[0] != 0x45) /* IP header version 4, 20 bytes long */
		return -1;
	if (u->ip[9] != 17) /* UDP */
		return -1;

	u->udp = u->ip + PCAP_UDP_IP_HEADER_BYTES;
	u->udpLength = (u->udp[4] << 8) | u->udp[5];
	if (u->udpLength < PCAP_UDP_HEADER_BYTES)
		return -1; /* Malformed */

	u->data = u->udp + PCAP_UDP_HEADER_BYTES;
	u->dataBytes = u->udpLength - PCAP_UDP_HEADER_BYTES;

	/* Decide this from the full length, before any truncated payload is trimmed. */
	int isRTP = u->dataBytes > PCAP_UDP_RTP_HEADER_BYTES &&
		(u->dataBytes - PCAP_UDP_RTP_HEADER_BYTES) % 188 == 0;

	if (u->dataBytes > capturedBytes - headers)
		u->dataBytes = capturedBytes - headers;

	u->payload = u->data;
	u->payloadBytes = u->dataBytes;
	if (isRTP) {
		u->payload += PCAP_UDP_RTP_HEADER_BYTES;
		u->payloadBytes -= PCAP_UDP_RTP_HEADER_BYTES;
	}

	return 0;
}

/**
 * @brief       Print the addresses, UDP length and first bytes of a packet, for the verbose modes.
 * @param[in]   const struct pcap_udp_s *u - from a successful pcap_udp_parse()
 */
static inline void pcap_udp_print(const struct pcap_udp_s *u)
{
	const uint8_t *ip = u->ip, *udp = u->udp;

	printf("%d.%d.%d.%d:%d -> %d.%d.%d.%d:%d : %4d :",
		ip[12], ip[13], ip[14], ip[15], (udp[0] << 8) | udp[1],
		ip[16], ip[17], ip[18], ip[19], (udp[2] << 8) | udp[3],
		u->udpLength);
	for (int i = 0; i < 4 && i < u->dataBytes; i++)
		printf(" %02x", u->data[i]);
	printf("\n");
}

#endif /* PCAP_UDP_H */
