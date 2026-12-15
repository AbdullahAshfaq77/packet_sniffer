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

int main(int argc, char **argv){
    int c;
    char log[255];
    FILE *log_file = NULL;

    packet_filter_t packet_filter = {0,NULL,NULL,0,0,NULL,NULL};

    struct sockaddr saddr;
    int sockfd , saddr_len , bufflen;

    unit8_t *buffer = (unit8_t*)malloc(65536);
    memset(buffer, 0, 65536);
}