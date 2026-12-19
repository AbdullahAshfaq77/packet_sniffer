#include <ctype.h>
#include<stdio.h>
#include<stdlib.h>
#include<string.h>
#include<unistd.h>
#include<stdint.h>
#include<netinet/in.h>
#include<getopt.h>
#include<errno.h>
#include<sys/ioctl.h>
#include<sys/socket.h>
#include<linux/if_packet.h>
#include<net/if.h>
#include<netinet/if_ether.h>
#include<netinet/ip.h>
#include<netinet/udp.h>
#include<netinet/tcp.h>
#include<arpa/inet.h>

#define exit_on_error(msg) do { perror(msg); exit(EXIT_FAILURE); } while (0)


typedef struct{
    uint8_t t_protocol;
    char *source_ip;
    char *dest_ip;
    uint16_t source_port;
    uint16_t dest_port;
    char * source_if_name;
    char * dest_if_name;
    uint8_t source_mac[6];
    uint8_t dest_mac[6];

}packet_filter_t;

struct sockaddr_in source_addr, dest_addr;


void get_mac(char *if_name, packet_filter_t *packet_filter , char *if_type){
    
    int fd;
    struct ifreq ifr;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_addr.sa_family = AF_INET;
    strncpy(ifr.ifr_name, if_name, IFNAMSIZ-1);
    ioctl(fd , SIOCGIFHWADDR, &ifr);
    close(fd);

    if(strcmp(if_type, "source") == 0){
       memcpy(packet_filter->source_mac, ifr.ifr_hwaddr.sa_data, sizeof(packet_filter->source_mac));
    }else{
        memcpy(packet_filter->dest_mac, ifr.ifr_hwaddr.sa_data, sizeof(packet_filter->dest_mac));
    }
}


uint8_t maccmp(uint8_t *mac1 , uint8_t *mac2){
    for(int i=0; i<6; i++){
        if(mac1[i] != mac2[i]){
            return 0;
        }
    }
    return 1;
}

uint8_t filter_ip(packet_filter_t *filter){
    if(filter->source_ip != NULL && strcmp(filter->source_ip, inet_ntoa(source_addr.sin_addr)) != 0){
        return 0;
    }
    if(filter->dest_ip != NULL && strcmp(filter->dest_ip, inet_ntoa(dest_addr.sin_addr)) != 0){
        return 0;
    }
    return 1;
}


uint8_t filter_port(uint16_t sport , uint16_t dport, packet_filter_t *filter){
    if(filter->source_port != 0 && filter->source_port != sport){
        return 0;
    }
    if(filter->dest_port != 0 && filter->dest_port != dport){
        return 0;
    }
    return 1;
}

void log_eth_headers(struct ethhdr *eth , FILE*lf){
    fprintf(lf , "\nEthernet Header\n");
    fprintf(lf , "\t-Source MAC:%.2X:%.2X:%.2X:%.2X:%.2X:%.2X\n", eth->h_source[0], eth->h_source[1], eth->h_source[2], eth->h_source[3], eth->h_source[4], eth->h_source[5]);
    fprintf(lf , "\t-Destination MAC:%.2X:%.2X:%.2X:%.2X:%.2X:%.2X\n", eth->h_dest[0], eth->h_dest[1], eth->h_dest[2], eth->h_dest[3], eth->h_dest[4], eth->h_dest[5]);
    fprintf(lf , "\t-Protocol: %d\n", ntohs(eth->h_proto));
}

void log_ip_headers(struct iphdr *ip , FILE*lf){
    fprintf(lf , "\nIP Header\n");
    fprintf(lf , "\t Version : %d\n", (uint32_t)ip->version);
    fprintf(lf , "\t Internet Header Length  :%d bytes\n", (uint32_t)ip->ihl*4);
    fprintf(lf , "\t Type of Service : %d\n", (uint32_t)ip->tos);
    fprintf(lf , "\t Total Length : %d bytes\n", ntohs(ip->tot_len));
    fprintf(lf , "\t Identification : %d\n", ntohs(ip->id));
    fprintf(lf , "\t Time to Live : %d\n", (uint32_t)ip->ttl);
    fprintf(lf , "\t Protocol : %d\n", (uint32_t)ip->protocol);
    fprintf(lf , "\t Header Checksum : %d\n", ntohs(ip->check));
    fprintf(lf , "\t Source IP : %s\n", inet_ntoa(source_addr.sin_addr));
    fprintf(lf , "\t Destination IP : %s\n", inet_ntoa(dest_addr.sin_addr));
}


void log_tcp_headers(struct tcphdr *tcp , FILE*lf){
    fprintf(lf , "\nTCP Header\n");
    fprintf(lf , "\t-Source Port : %u\n", ntohs(tcp->source));
    fprintf(lf , "\t-Destination Port : %u\n", ntohs(tcp->dest));
    fprintf(lf , "\t-Sequence Number : %u\n", ntohl(tcp->seq));
    fprintf(lf , "\t-Acknowledgment Number : %u\n", ntohl(tcp->ack_seq));
    fprintf(lf , "\t-Header Length : %d bytes\n", (uint32_t)tcp->doff*4);
    fprintf(lf , "\t----------Flags---------");
    fprintf(lf , "\t-Urgent Flag : %d\n", (uint32_t)tcp->urg);
    fprintf(lf , "\t-Acknowledgment Flag : %d\n", (uint32_t)tcp->ack);
    fprintf(lf , "\t-Push Flag : %d\n", (uint32_t)tcp->psh);
    fprintf(lf , "\t-Reset Flag : %d\n", (uint32_t)tcp->rst);
    fprintf(lf , "\t-Synchronize Flag : %d\n", (uint32_t)tcp->syn);
    fprintf(lf , "\t-Finish Flag : %d\n", (uint32_t)tcp->fin);
    fprintf(lf , "\t-Window Size : %d\n", ntohs(tcp->window));
    fprintf(lf , "\t-Checksum : %d\n", ntohs(tcp->check));
    fprintf(lf , "\t-Urgent Pointer : %d\n", tcp->urg_ptr);

}

void log_udp_headers(struct udphdr *udp , FILE *lf){
    fprintf(lf , "\nUDP Header\n");
    fprintf(lf , "\t-Source Port : %d\n", ntohs(udp->source));
    fprintf(lf , "\t-Destination Port : %d\n", ntohs(udp->dest));
    fprintf(lf , "\t-UDP Length : %d\n", ntohs(udp->len));
    fprintf(lf , "\t-UDP Checksum : %d\n", ntohs(udp->check));
}


void log_payload(uint8_t *buffer, int bufflen, int iphdrlen, uint8_t t_protocol, FILE *lf, struct tcphdr *tcp) {
    uint32_t t_protocol_header_size = sizeof(struct udphdr);
    if (t_protocol == IPPROTO_TCP) {
        t_protocol_header_size = (uint32_t)tcp->doff * 4;
    }
    uint8_t *packet_data = (buffer + sizeof(struct ethhdr) + iphdrlen + t_protocol_header_size);
    int remaining_data_size = bufflen - (sizeof(struct ethhdr) + iphdrlen + t_protocol_header_size);

    fprintf(lf, "\nData\n");
    for (int i = 0; i < remaining_data_size; i++) {
        if (i != 0 && i % 16 == 0) {
            fprintf(lf, "\n");
        }
        fprintf(lf, " %2.X ", packet_data[i]);
    }
    fprintf(lf, "\n");
}
void process_packet(uint8_t *buffer,int bufflen, packet_filter_t *packet_filter, FILE*lf){
    int iphdrlen;

    struct ethhdr *eth  = (struct ethhdr*)(buffer);

    if(ntohs(eth->h_proto) != ETH_P_IP){
        return;
    }

    if(packet_filter->source_if_name !=NULL && maccmp(packet_filter->source_mac, eth->h_source)==0){
        return;
    }
    if(packet_filter->dest_if_name !=NULL && maccmp(packet_filter->dest_mac, eth->h_dest)==0){
        return;
    }

    struct iphdr *ip = (struct iphdr*)(buffer + sizeof(struct ethhdr));
    iphdrlen = ip->ihl*4;

    memset(&source_addr, 0, sizeof(source_addr));
    memset(&dest_addr, 0, sizeof(dest_addr));
    source_addr.sin_addr.s_addr = ip->saddr;
    dest_addr.sin_addr.s_addr = ip->daddr;

    if(filter_ip(packet_filter)==0){
        return;
    }

    if(packet_filter->t_protocol != 0 && ip->protocol != packet_filter->t_protocol){
        return;

    }
    struct tcphdr *tcp = NULL;
    struct udphdr *udp = NULL;
    if(ip->protocol == IPPROTO_TCP){
        tcp = (struct tcphdr *)(buffer + iphdrlen + sizeof(struct ethhdr));
        if(filter_port(ntohs(tcp->source), ntohs(tcp->dest), packet_filter)==0){
            return;
        }
    }else if(ip->protocol == IPPROTO_UDP){
        udp = (struct udphdr *)(buffer + iphdrlen + sizeof(struct ethhdr));
        if(filter_port(ntohs(udp->source), ntohs(udp->dest), packet_filter)==0){
            return;
        }
    }else{
        return;
    }

    log_eth_headers(eth, lf);
    log_ip_headers(ip, lf);

    if(tcp != NULL){
        log_tcp_headers(tcp, lf);
    }
    if(udp != NULL){
        log_udp_headers(udp, lf);
    }

    log_payload(buffer, bufflen, iphdrlen, ip->protocol, lf, tcp);
}

int main(int argc, char **argv){
    int c;
    char log[255] = {0};
    FILE *log_file = NULL;

    packet_filter_t packet_filter = {0};

    struct sockaddr saddr;
    int sockfd , bufflen;
    socklen_t saddr_len;

    uint8_t *buffer = (uint8_t*)malloc(65536);
    memset(buffer, 0, 65536);

    sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

    if(sockfd < 0){
        exit_on_error("socket");
    }
    while(1){
        static struct option long_options[] ={
            {"sip", required_argument, NULL, 's'},
            {"dip", required_argument, NULL, 'd'},
            {"sport", required_argument, NULL, 'p'},
            {"dport", required_argument, NULL, 'o'},
            {"sif", required_argument, NULL, 'i'},
            {"dif", required_argument, NULL, 'g'},
            {"logfile", required_argument, NULL, 'l'},
            {"tcp", no_argument, NULL, 't'},
            {"udp", no_argument, NULL, 'u'},
            {NULL, 0, NULL, 0}
        };
        c = getopt_long(argc, argv, "s:d:p:o:i:g:l:tu", long_options, NULL);

        if(c==-1){
            break;
        }
        switch(c){
            case 't':
                packet_filter.t_protocol = IPPROTO_TCP;
                break;
            case 'u':
                packet_filter.t_protocol = IPPROTO_UDP;
                break;
            case 's':
                packet_filter.source_ip = optarg;
                break;
            case 'd':
                packet_filter.dest_ip = optarg;
                break;
            case 'p':
                packet_filter.source_port = (uint16_t)atoi(optarg);
                break;
            case 'o':
                packet_filter.dest_port = (uint16_t)atoi(optarg);
                break;
            case 'i':
                packet_filter.source_if_name = optarg;
                break;
            case 'g':
                packet_filter.dest_if_name = optarg;
                break;
            case 'l':
              strcpy(log, optarg);
              break;
            default:
               abort();
        }
    }
    printf("t_protocol: %d\n", packet_filter.t_protocol);
    printf("source_ip: %s\n", packet_filter.source_ip);
    printf("dest_ip: %s\n", packet_filter.dest_ip);
    printf("source_port: %d\n", packet_filter.source_port);
    printf("dest_port: %d\n", packet_filter.dest_port);
    printf("source_if_name: %s\n", packet_filter.source_if_name);
    printf("dest_if_name: %s\n", packet_filter.dest_if_name);


    if(strlen(log) == 0){
        strcpy(log, "snipher_log.txt");
    }
    log_file = fopen(log, "w");
    if(!log_file){
        exit_on_error("fopen");
    }

    if(packet_filter.source_if_name !=NULL){
        get_mac(packet_filter.source_if_name, &packet_filter, "source");
    }
    if(packet_filter.dest_if_name !=NULL){
        get_mac(packet_filter.dest_if_name, &packet_filter, "dest");
    }

    while(1){
        saddr_len = sizeof source_addr;
        bufflen = recvfrom(sockfd, buffer, 65536, 0, &saddr, (socklen_t*)&saddr_len);
        if(bufflen < 0){
            exit_on_error("recvfrom");
        }
        process_packet(buffer, bufflen, &packet_filter, log_file);
        fflush(log_file);
    }
}