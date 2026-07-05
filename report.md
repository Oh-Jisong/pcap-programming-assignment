# [WHS][PCAP Programming] 보고서

## 1. 과제 개요

이번 과제는 C 기반 PCAP API인 `libpcap`을 사용해서 네트워크 패킷을 직접 캡처하고 패킷 안에 들어 있는 주요 정보를 출력하는 프로그램을 작성하는 것이다. 단순히 패킷이 잡혔다는 것만 확인하는 것이 아니라 패킷의 앞부분부터 차례대로 Ethernet Header, IP Header, TCP Header를 해석하고 TCP 뒤에 실제 Application Data가 있으면 그 내용까지 출력하도록 구현했다.

과제에서 요구한 출력 항목은 다음과 같다.

- Ethernet Header: 출발지 MAC 주소, 목적지 MAC 주소
- IP Header: 출발지 IP 주소, 목적지 IP 주소
- TCP Header: 출발지 포트, 목적지 포트
- HTTP/Application Message: TCP payload에 해당하는 응용 계층 데이터

과제 조건에 따라 TCP 패킷만 대상으로 했고 UDP 패킷은 처리하지 않도록 했다. HTTP 메시지를 눈으로 확인하기 위해 최종 테스트에서는 `tcp port 80` 필터를 적용하고 `curl http://example.com` 요청을 보냈다.

---

## 2. 패킷 구조에 대한 이해

수업에서 패킷은 여러 계층의 데이터가 순서대로 붙어서 만들어진다고 배웠다. 이번 과제에서 직접 다룬 구조는 아래와 같다.

```text
Ethernet Header | IP Header | TCP Header | Application Data
```

Ethernet Header는 데이터 링크 계층에 해당하며 같은 네트워크 구간에서 프레임을 전달할 때 필요한 MAC 주소 정보를 가진다. 이 부분에서 출발지 MAC 주소와 목적지 MAC 주소를 확인할 수 있다.

IP Header는 네트워크 계층에 해당하며 출발지 IP 주소와 목적지 IP 주소를 가진다. 또 `protocol` 필드를 통해 상위 계층 프로토콜이 TCP인지 UDP인지 구분할 수 있다.

TCP Header는 전송 계층에 해당하며 출발지 포트와 목적지 포트를 가진다. HTTP의 경우 일반적으로 TCP 80번 포트를 사용하므로 80번 포트로 오가는 TCP 패킷을 보면 HTTP 요청과 응답을 확인할 수 있다.

마지막으로 Application Data는 TCP Header 뒤에 위치하는 실제 데이터이다. HTTP 통신에서는 이 부분에 `GET / HTTP/1.1` 같은 요청 메시지나 `HTTP/1.1 200 OK` 같은 응답 메시지가 들어간다.

---

## 3. 개발 환경

구현과 실행은 다음 환경에서 진행했다.

```text
OS       : WSL Ubuntu
Language : C
Library  : libpcap
Compiler : gcc
Build    : make
Test     : curl
```

필요한 패키지는 아래 명령어로 설치했다.

```bash
sudo apt update
sudo apt install -y gcc make libpcap-dev curl
```

---

## 4. 파일 구성

프로젝트 구조는 다음과 같이 구성했다.

```text
pcap-programming-assignment/
├── Makefile
├── README.md
├── myheader.h
├── pcap_parser.c
├── sample_output.txt
└── report/
    ├── report.md
    └── images/
```

각 파일의 역할은 다음과 같다.

| 파일명 | 설명 |
| --- | --- |
| `pcap_parser.c` | 패킷 캡처와 헤더 파싱을 수행하는 메인 코드 |
| `myheader.h` | Ethernet, IP, TCP Header 구조체를 정의한 헤더 파일 |
| `Makefile` | `make` 명령어로 컴파일하기 위한 파일 |
| `sample_output.txt` | 실행 결과를 저장한 파일 |
| `README.md` | 실행 방법과 구현 내용을 정리한 파일 |
| `report/report.md` | 제출 보고서 초안 |

---

## 5. 구현 과정

### 5.1 패킷 캡처 시작

패킷 캡처는 `pcap_open_live()`를 사용했다. 먼저 `pcap_lookupdev()`로 기본 네트워크 디바이스를 찾고 그 디바이스를 대상으로 실시간 캡처를 시작했다.

```c
char *dev = pcap_lookupdev(errbuf);

handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
```

실행 결과 WSL Ubuntu 환경에서는 기본 디바이스가 `eth0`로 잡혔다.

```text
Device: eth0
Start packet sniffing... Press Ctrl+C to stop.
```

### 5.2 TCP 80번 포트 필터 적용

처음에는 TCP 패킷 전체를 캡처했는데 실제 실행 환경에서는 HTTPS 443번 포트 패킷이 많이 잡혔다. HTTPS도 TCP payload를 가지고 있지만 암호화되어 있어서 사람이 읽을 수 있는 HTTP 메시지 형태로 보이지 않았다.

그래서 HTTP 메시지를 정확하게 확인하기 위해 BPF 필터를 사용해서 TCP 80번 포트만 캡처하도록 했다.

```c
struct bpf_program fp;
char filter_exp[] = "tcp port 80";
bpf_u_int32 net = 0;

pcap_compile(handle, &fp, filter_exp, 0, net);
pcap_setfilter(handle, &fp);
```

실행 시 다음과 같이 필터가 적용된 것을 확인했다.

```text
Filter: tcp port 80
```

### 5.3 Ethernet Header 파싱

캡처한 패킷의 가장 앞부분은 Ethernet Header이다. 그래서 패킷 시작 주소를 Ethernet Header 구조체로 변환했다.

```c
struct ethheader *eth = (struct ethheader *)packet;
```

그 다음 Source MAC Address와 Destination MAC Address를 출력했다.

```c
printf("Src MAC: ");
print_mac(eth->ether_shost);

printf("Dst MAC: ");
print_mac(eth->ether_dhost);
```

또한 Ethernet Header의 `ether_type` 값을 확인해서 IPv4 패킷만 처리하도록 했다.

```c
if (ntohs(eth->ether_type) != ETHER_TYPE_IP) {
    return;
}
```

### 5.4 IP Header 파싱

IP Header는 Ethernet Header 바로 뒤에 위치하므로 다음과 같이 접근했다.

```c
struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));
```

IP Header에서는 출발지 IP와 목적지 IP를 출력했다.

```c
printf("Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
printf("Dst IP: %s\n", inet_ntoa(ip->iph_destip));
```

그리고 과제 조건에 맞게 TCP 패킷만 처리하기 위해 `iph_protocol` 값을 확인했다. TCP의 protocol 번호는 6이므로 TCP가 아니면 바로 return 하도록 했다.

```c
if (ip->iph_protocol != IP_PROTOCOL_TCP) {
    return;
}
```

### 5.5 TCP Header 파싱

TCP Header는 IP Header 뒤에 위치한다. 여기서 중요한 점은 IP Header 길이가 항상 20바이트로 고정되는 것이 아니라는 점이다. IP Header에는 옵션 필드가 붙을 수 있기 때문에 Header 안에 있는 길이 정보를 사용해야 한다.

그래서 `iph_ihl` 값을 이용해 IP Header 길이를 계산했다.

```c
int ip_header_len = ip->iph_ihl * 4;
```

그 다음 TCP Header 시작 위치를 계산했다.

```c
struct tcpheader *tcp =
    (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);
```

TCP Header에서는 출발지 포트와 목적지 포트를 출력했다. 포트 번호는 네트워크 바이트 순서로 저장되어 있으므로 출력할 때 `ntohs()`를 사용했다.

```c
printf("Src Port: %d\n", ntohs(tcp->th_sport));
printf("Dst Port: %d\n", ntohs(tcp->th_dport));
```

### 5.6 Application Data 위치 계산

Application Data는 TCP Header 뒤에 위치한다. TCP Header도 옵션 필드에 따라 길이가 달라질 수 있기 때문에 TCP Header 길이 역시 직접 계산해야 한다.

```c
int tcp_header_len = tcp->th_off * 4;
```

최종적으로 Application Data의 시작 위치는 다음과 같이 계산했다.

```c
const u_char *payload = packet
                      + sizeof(struct ethheader)
                      + ip_header_len
                      + tcp_header_len;
```

Payload 길이는 IP 전체 길이에서 IP Header 길이와 TCP Header 길이를 뺀 값으로 계산했다.

```c
int total_ip_len = ntohs(ip->iph_len);
int payload_len = total_ip_len - ip_header_len - tcp_header_len;
```

이 부분이 이번 과제에서 가장 신경 쓴 부분이다. 단순히 Ethernet 14바이트, IP 20바이트, TCP 20바이트라고 고정해서 더하면 옵션이 있는 패킷에서는 Application Data 위치가 틀릴 수 있다. 그래서 과제 공지에서 강조한 것처럼 IP Header와 TCP Header 내부의 길이 정보를 사용했다.

---

## 6. 실행 방법

컴파일은 다음 명령어로 진행했다.

```bash
make
```

패킷 캡처는 관리자 권한이 필요하므로 아래처럼 실행했다.

```bash
sudo ./pcap_parser
```

실행 결과를 파일로 저장할 때는 `tee`를 사용했다.

```bash
sudo ./pcap_parser | tee sample_output.txt
```

HTTP 요청을 발생시키기 위해 다른 터미널에서 아래 명령어를 실행했다.

```bash
curl -v http://example.com
```

---

## 7. 실행 결과

### 7.1 HTTP Request 패킷

아래는 `curl http://example.com` 요청을 보냈을 때 캡처된 HTTP Request 패킷이다.

```text
================ Packet Captured ================
[Ethernet Header]
Src MAC: 00:15:5d:1f:8b:bf
Dst MAC: 00:15:5d:1f:84:a9

[IP Header]
Src IP: 172.28.104.13
Dst IP: 104.20.23.154

[TCP Header]
Src Port: 45254
Dst Port: 80

[HTTP/Application Message]
Payload Length: 74 bytes
Message:
GET / HTTP/1.1
Host: example.com
User-Agent: curl/8.5.0
Accept: */*
=================================================
```

이 패킷은 내 WSL 환경에서 `example.com` 서버로 HTTP 요청을 보낸 패킷이다. 목적지 포트가 80번이고 Application Message에 `GET / HTTP/1.1`이 출력되었기 때문에 HTTP Request가 정상적으로 잡힌 것을 확인할 수 있다.

![HTTP Request 패킷 캡처 화면](images/01_http_request_packet.png)

### 7.2 HTTP Response 패킷

아래는 서버에서 돌아온 HTTP Response 패킷이다.

```text
================ Packet Captured ================
[Ethernet Header]
Src MAC: 00:15:5d:1f:84:a9
Dst MAC: 00:15:5d:1f:8b:bf

[IP Header]
Src IP: 104.20.23.154
Dst IP: 172.28.104.13

[TCP Header]
Src Port: 80
Dst Port: 45254

[HTTP/Application Message]
Payload Length: 868 bytes
Message:
HTTP/1.1 200 OK
Date: Sun, 05 Jul 2026 11:13:03 GMT
Content-Type: text/html
Transfer-Encoding: chunked
Connection: keep-alive
Server: cloudflare
...
=================================================
```

응답 패킷에서는 출발지 포트가 80번이고 Application Message에 `HTTP/1.1 200 OK`가 출력되었다. 즉 HTTP Response의 payload까지 정상적으로 파싱된 것을 확인했다.

![HTTP Response 패킷 캡처 화면](images/02_http_response_packet.png)

### 7.3 curl 실행 화면

다른 터미널에서 실행한 `curl -v http://example.com` 결과에서도 요청과 응답이 정상적으로 오간 것을 확인했다.

```text
> GET / HTTP/1.1
> Host: example.com
> User-Agent: curl/8.5.0
> Accept: */*

< HTTP/1.1 200 OK
< Content-Type: text/html
< Server: cloudflare
```

![curl HTTP 테스트 화면](images/03_curl_http_test.png)

---

## 8. 구현하면서 확인한 점

### 8.1 TCP 패킷만 처리

IP Header의 protocol 값을 확인해서 TCP 패킷만 처리했다. 이 조건이 없으면 UDP나 ICMP 같은 다른 패킷까지 처리할 수 있기 때문에 과제 조건에 맞지 않는다.

### 8.2 Header Length를 반드시 사용해야 함

IP Header와 TCP Header는 옵션 필드 때문에 길이가 달라질 수 있다. 그래서 Application Data의 위치를 계산할 때 고정값을 사용하지 않고 `ip_header_len`과 `tcp_header_len`을 사용했다.

```c
int ip_header_len = ip->iph_ihl * 4;
int tcp_header_len = tcp->th_off * 4;
```

이 계산을 통해 실제 payload 시작 위치를 구할 수 있었다.

### 8.3 Network Byte Order 변환

네트워크 통신에서는 Big Endian 방식의 Network Byte Order를 사용한다. 내 실행 환경의 Host Byte Order와 다를 수 있으므로 포트 번호와 IP 전체 길이를 사용할 때 `ntohs()`를 사용했다.

```c
ntohs(tcp->th_sport)
ntohs(tcp->th_dport)
ntohs(ip->iph_len)
```

### 8.4 HTTP와 HTTPS의 차이

처음 실행했을 때는 443번 포트의 HTTPS 패킷이 많이 잡혔다. payload가 있더라도 암호화되어 있어서 사람이 읽을 수 있는 메시지처럼 보이지 않았다. 그래서 HTTP 메시지를 확인하기 위해 80번 포트로 필터링했고 그 결과 `GET / HTTP/1.1`과 `HTTP/1.1 200 OK`를 확인할 수 있었다.

---

## 9. 코드 일부

Application Data 위치를 계산하는 핵심 코드는 다음과 같다.

```c
int ip_header_len = ip->iph_ihl * 4;

struct tcpheader *tcp =
    (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);

int tcp_header_len = tcp->th_off * 4;

int total_ip_len = ntohs(ip->iph_len);
int payload_len = total_ip_len - ip_header_len - tcp_header_len;

const u_char *payload = packet
                      + sizeof(struct ethheader)
                      + ip_header_len
                      + tcp_header_len;
```

이 코드는 Ethernet Header 다음의 IP Header를 찾고 IP Header 길이를 이용해 TCP Header 위치를 계산한 뒤, TCP Header 길이까지 반영해서 Application Data의 시작 위치를 찾는다.

---

## 10. 느낀 점

이번 과제를 하면서 패킷이 실제로 어떤 구조로 들어오는지 직접 확인할 수 있었다. Wireshark 같은 도구로 보는 것과 다르게 C 코드에서 직접 포인터를 이동시키면서 Header를 하나씩 해석하니 계층별 구조가 더 잘 이해됐다.

특히 가장 중요했던 부분은 Header 길이를 고정값으로 생각하면 안 된다는 점이었다. IP Header와 TCP Header는 옵션이 붙으면 길이가 달라질 수 있기 때문에 내부의 길이 필드를 사용해서 다음 Header나 payload의 위치를 계산해야 했다.

또 HTTP와 HTTPS의 차이도 실행하면서 확인했다. HTTPS 패킷은 payload가 있어도 암호화되어 사람이 읽기 어려웠고 HTTP 80번 포트로 요청을 보냈을 때만 GET 요청과 200 OK 응답이 평문으로 보였다. 이 점 때문에 최종 테스트에서는 `tcp port 80` 필터를 적용했다.

---

## 11. GitHub 링크

```text
https://github.com/Oh-Jisong/pcap-programming-assignment
```
