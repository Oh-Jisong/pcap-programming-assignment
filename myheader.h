#ifndef MYHEADER_H
#define MYHEADER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

/*
 * Ethernet Header
 * - dst mac: 목적지 MAC 주소
 * - src mac: 출발지 MAC 주소
 * - ether_type: 상위 프로토콜 타입
 */
struct ethheader {
    unsigned char ether_dhost[6];  // Destination MAC
    unsigned char ether_shost[6];  // Source MAC
    unsigned short ether_type;     // Protocol type
};

/*
 * IP Header
 * - iph_ihl: IP header length
 * - iph_protocol: TCP/UDP/ICMP 구분
 * - iph_sourceip: 출발지 IP
 * - iph_destip: 목적지 IP
 */
struct ipheader {
#if __BYTE_ORDER == __LITTLE_ENDIAN
    unsigned int iph_ihl:4;
    unsigned int iph_ver:4;
#else
    unsigned int iph_ver:4;
    unsigned int iph_ihl:4;
#endif
    unsigned char iph_tos;
    unsigned short iph_len;
    unsigned short iph_ident;
    unsigned short iph_flag_offset;
    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
};

/*
 * TCP Header
 * - th_sport: 출발지 포트
 * - th_dport: 목적지 포트
 * - th_off: TCP header length
 */
struct tcpheader {
    unsigned short th_sport;
    unsigned short th_dport;
    unsigned int th_seq;
    unsigned int th_ack;

#if __BYTE_ORDER == __LITTLE_ENDIAN
    unsigned char th_x2:4;
    unsigned char th_off:4;
#else
    unsigned char th_off:4;
    unsigned char th_x2:4;
#endif

    unsigned char th_flags;
    unsigned short th_win;
    unsigned short th_sum;
    unsigned short th_urp;
};

#endif