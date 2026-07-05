#include <pcap.h>
#include "myheader.h"

#define ETHER_TYPE_IP 0x0800
#define IP_PROTOCOL_TCP 6

void print_mac(const unsigned char *mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    struct ethheader *eth = (struct ethheader *)packet;

    if (ntohs(eth->ether_type) != ETHER_TYPE_IP) {
        return;
    }

    struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));

    if (ip->iph_protocol != IP_PROTOCOL_TCP) {
        return;
    }

    int ip_header_len = ip->iph_ihl * 4;

    struct tcpheader *tcp = (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);

    int tcp_header_len = tcp->th_off * 4;

    int total_ip_len = ntohs(ip->iph_len);
    int payload_len = total_ip_len - ip_header_len - tcp_header_len;

    const u_char *payload = packet + sizeof(struct ethheader) + ip_header_len + tcp_header_len;

    printf("\n================ Packet Captured ================\n");

    printf("[Ethernet Header]\n");
    printf("Src MAC: ");
    print_mac(eth->ether_shost);
    printf("\n");

    printf("Dst MAC: ");
    print_mac(eth->ether_dhost);
    printf("\n");

    printf("\n[IP Header]\n");
    printf("Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Dst IP: %s\n", inet_ntoa(ip->iph_destip));

    printf("\n[TCP Header]\n");
    printf("Src Port: %d\n", ntohs(tcp->th_sport));
    printf("Dst Port: %d\n", ntohs(tcp->th_dport));

    printf("\n[HTTP/Application Message]\n");

    if (payload_len > 0) {
        printf("Payload Length: %d bytes\n", payload_len);
        printf("Message:\n");

        for (int i = 0; i < payload_len; i++) {
            if (payload[i] >= 32 && payload[i] <= 126) {
                printf("%c", payload[i]);
            } else if (payload[i] == '\n' || payload[i] == '\r' || payload[i] == '\t') {
                printf("%c", payload[i]);
            } else {
                printf(".");
            }
        }

        printf("\n");
    } else {
        printf("No Application Data\n");
    }

    printf("=================================================\n");
}

int main() {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];

    char *dev = pcap_lookupdev(errbuf);

    if (dev == NULL) {
        fprintf(stderr, "Could not find default device: %s\n", errbuf);
        return 1;
    }

    printf("Device: %s\n", dev);
    printf("Start packet sniffing... Press Ctrl+C to stop.\n");

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);

    if (handle == NULL) {
        fprintf(stderr, "Could not open device %s: %s\n", dev, errbuf);
        return 1;
    }

    /*
    * TCP port 80만 캡처하도록 필터 설정
    * - HTTP는 일반적으로 TCP 80번 포트를 사용
    * - HTTPS 443 패킷은 암호화되어 사람이 읽기 어려우므로 제외
    */
    struct bpf_program fp;
    char filter_exp[] = "tcp port 80";
    bpf_u_int32 net = 0;

    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Could not parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 1;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Could not install filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 1;
    }

    printf("Filter: %s\n", filter_exp);

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);

    return 0;
}