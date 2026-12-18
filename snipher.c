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


typdef struct{
    unit8_t t_protocol;
    char *source_ip;
    char *dest_ip;
    unit16_t source_port;
    unit16_t dest_port;
    char * source_if_name;
    char * dest_if_name;
    unit8_t source_mac[6];
    unit8_t dest_mac[6];

}packet_filter_t;

struct sockaddr_in source_addr, dest_addr;


void get_mac(char *if_name, packet_filter_t *packet_filter , char *if_type){
    
    int fd;
    struct ifreq ifr;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    idr.idr_addr.sa_family = AF_INET;
    strncpy(idr.ifr_name, if_name, IFNAMSIZ-1);
    ioctl(fd , SIOCGIFHWADDR, &idr);
    close(fd);

    if(strcmp(if_type, "source") == 0){
       strcpy(packet_filter->source_mac, (unit8_t*)ifr.ifr_hwaddr.sa_data);
    }else{
        strcpy(packet_filter->dest_mac, (unit8_t*)ifr.ifr_hwaddr.sa_data);
    }
}


unit8_t maccmp(unit8_t *mac1 , unit8_t *mac2){
    for(int i=0; i<6; i++){
        if(mac1[i] != mac2[i]){
            return 0;
        }
    }
    return 1;
}

unit8_t filter_ip(packet_filter_t *filter){
    if(filter->source_ip != NULL && strcmp(filter->source_ip, inet_ntoa(source_addr.sin_addr)) != 0){
        return 0;
    }
    if(filter->dest_ip != NULL && strcmp(filter->dest_ip, inet_ntoa(dest_addr.sin_addr)) != 0){
        return 0;
    }
    return 1;
}


void process_packet(unit8_t *buffer,int bufflen, packet_filter_t *packet_filter, FILE*lf){
    int iphdrlen;

    struct ethhdr *eth  = (struct ethhdr*)(buffer);

    if(ntohs(eth->h_proto !=0x0800)){
        return;
    }

    if(packet_filter->source_if_name !=NULL && maccmp(packet_filter->source_mac, eth->h_source)==0){
        return;
    }
    if(packet_filter->dest_if_name !=NULL && maccmp(packet_filter->dest_mac, eth->h_dest)==0){
        return;
    }

    struct iphdr *ip = (struct iphdr*)(buffer + sizeof(struct ethhdr));
    iphrlen = ip->ihl*4;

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
}

int main(int argc, char **argv){
    int c;
    char log[255];
    FILE *log_file = NULL;

    packet_filter_t packet_filter = {0,NULL,NULL,0,0,NULL,NULL};

    struct sockaddr saddr;
    int sockfd , saddr_len , bufflen;

    unit8_t *buffer = (unit8_t*)malloc(65536);
    memset(buffer, 0, 65536);

    sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));

    if(sockfd < 0){
        exit_on_error("socket");
    }
    while(1){
        static struct option long_options[] ={
            {"sip" required_argument,NULL,'s'},
            {"dip" required_argument,NULL,'d'},
            {"sport" required_argument,NULL,'p'},
            {"dport" required_argument,NULL,'o'},
            {"sif" required_argument,NULL,'i'},
            {"dif" required_argument,NULL,'g'},
            {logfile required_argument,NULL,'l'},
            {tcp , no_argument,NULL,'t'},
            {udp , no_argument,NULL,'u'},
            {NULL, 0, NULL, 0}
        }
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
                packet_filter.source_ip = atoip(optarg);
                break;
            case 'd':
                packet_filter.dest_ip = atoip(optarg);
                break;
            case 'p':
                packet_filter.source_port = optarg;
                break;
            case 'd':
                packet_filter.dest_port = optarg;
                break;
            case 'i':
                packet_filter.source_if_name = optarg;
                break;
            case 'g':
                packet_filter.dest_if_name = optarg;
                break;
            case 'f':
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
    logfile = fopen(log, "w")
    if(!logfile){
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
        process_packet(buffer, bufflen, &packet_filter, logfile);
        fflush(logfile);
    }
}