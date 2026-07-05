# PCAP Programming Assignment

## 1. 과제 개요

본 과제는 C 기반 PCAP API인 `libpcap`을 활용하여 네트워크 패킷을 캡처하고

캡처한 패킷의 주요 헤더 정보와 Application 계층 데이터를 출력하는 프로그램을 작성하는 것이다.

프로그램은 TCP 패킷만을 대상으로 하며 다음 정보를 출력한다.

- Ethernet Header
  - Source MAC Address
  - Destination MAC Address
- IP Header
  - Source IP Address
  - Destination IP Address
- TCP Header
  - Source Port
  - Destination Port
- HTTP/Application Message
  - Application 계층의 데이터, 즉 TCP payload

본 구현에서는 HTTP 메시지를 명확하게 확인하기 위해 `tcp port 80` BPF 필터를 적용하였다.

---

## 2. 개발 환경

- OS: Ubuntu / WSL Ubuntu
- Language: C
- Library: libpcap
- Compiler: gcc
- Build Tool: make
- Test Tool: curl

---

## 3. 파일 구성

```text
pcap-programming-assignment/
├── Makefile
├── README.md
├── myheader.h
├── pcap_parser.c
├── sample_output.txt
└── report/
    └── report.md
```

### 주요 파일 설명

| 파일명 | 설명 |
| --- | --- |
| `pcap_parser.c` | libpcap을 이용하여 패킷을 캡처하고 Ethernet/IP/TCP/Application 데이터를 출력하는 메인 코드 |
| `myheader.h` | Ethernet Header, IP Header, TCP Header 구조체 정의 |
| `Makefile` | 컴파일 자동화를 위한 빌드 파일 |
| `sample_output.txt` | 프로그램 실행 결과 예시 |
| `report/report.md` | 제출 보고서 초안 |

---

## 4. 설치 방법

Ubuntu 또는 WSL Ubuntu 환경에서 다음 패키지를 설치한다.

```bash
sudo apt update
sudo apt install -y gcc make libpcap-dev curl
```

---

## 5. 빌드 방법

프로젝트 디렉터리에서 다음 명령어를 실행한다.

```bash
make
```

빌드가 성공하면 `pcap_parser` 실행 파일이 생성된다.

빌드 결과물을 삭제하려면 다음 명령어를 실행한다.

```bash
make clean
```

---

## 6. 실행 방법

패킷 캡처는 네트워크 인터페이스 접근 권한이 필요하므로 `sudo`를 사용하여 실행한다.

```bash
sudo ./pcap_parser
```

실행 결과를 파일로 저장하려면 다음과 같이 실행한다.

```bash
sudo ./pcap_parser | tee sample_output.txt
```

프로그램 실행 후 다른 터미널에서 HTTP 요청을 발생시킨다.

```bash
curl -v http://example.com
```

---

## 7. 주요 구현 내용

### 7.1 libpcap을 이용한 패킷 캡처

`pcap_lookupdev()`를 사용하여 기본 네트워크 디바이스를 찾고

`pcap_open_live()`를 사용하여 해당 디바이스에서 패킷 캡처를 시작한다.

```c
char *dev = pcap_lookupdev(errbuf);
handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
```

### 7.2 TCP 80번 포트 필터 적용

HTTP 메시지를 확인하기 위해 BPF 필터를 사용하여 TCP 80번 포트 패킷만 캡처하도록 설정하였다.

```c
struct bpf_program fp;
char filter_exp[] = "tcp port 80";

pcap_compile(handle, &fp, filter_exp, 0, net);
pcap_setfilter(handle, &fp);
```

처음에는 TCP 패킷 전체를 캡처했지만

HTTPS 443번 포트 패킷은 암호화되어 Application Data가 사람이 읽을 수 있는 HTTP 메시지로 출력되지 않았다. 

따라서 HTTP 평문 메시지를 확인하기 위해 `tcp port 80` 필터를 적용하였다.

### 7.3 Ethernet Header 파싱

캡처한 패킷의 시작 위치를 Ethernet Header 구조체로 변환하여 Source MAC Address와 Destination MAC Address를 출력한다.

```c
struct ethheader *eth = (struct ethheader *)packet;
```

EtherType 값이 IPv4가 아닌 경우에는 처리하지 않는다.

```c
if (ntohs(eth->ether_type) != ETHER_TYPE_IP) {
    return;
}
```

### 7.4 IP Header 파싱

Ethernet Header 다음 위치에 IP Header가 존재하므로 다음과 같이 IP Header 위치를 계산한다.

```c
struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader));
```

IP Header에서는 Source IP Address와 Destination IP Address를 출력한다. 

또한 `iph_protocol` 값을 확인하여 TCP 패킷만 처리한다.

```c
if (ip->iph_protocol != IP_PROTOCOL_TCP) {
    return;
}
```

### 7.5 TCP Header 파싱

IP Header는 옵션 필드에 따라 길이가 달라질 수 있으므로

IP Header Length 값을 이용하여 TCP Header의 시작 위치를 계산한다.

```c
int ip_header_len = ip->iph_ihl * 4;

struct tcpheader *tcp =
    (struct tcpheader *)(packet + sizeof(struct ethheader) + ip_header_len);
```

TCP Header에서는 Source Port와 Destination Port를 출력한다. 

포트 번호는 Network Byte Order로 저장되어 있으므로 `ntohs()`를 사용하여 Host Byte Order로 변환한다.

```c
printf("Src Port: %d\n", ntohs(tcp->th_sport));
printf("Dst Port: %d\n", ntohs(tcp->th_dport));
```

### 7.6 Application Data 위치 계산

Application Data는 Ethernet Header, IP Header, TCP Header 뒤에 위치한다. 

TCP Header 역시 옵션 필드에 따라 길이가 달라질 수 있으므로 TCP Header Length 값을 이용한다.

```c
int tcp_header_len = tcp->th_off * 4;
```

Application Data의 시작 위치는 다음과 같이 계산한다.

```c
const u_char *payload = packet
                      + sizeof(struct ethheader)
                      + ip_header_len
                      + tcp_header_len;
```

Payload 길이는 IP 전체 길이에서 IP Header 길이와 TCP Header 길이를 뺀 값으로 계산한다.

```c
int total_ip_len = ntohs(ip->iph_len);
int payload_len = total_ip_len - ip_header_len - tcp_header_len;
```

Payload 길이가 0보다 크면 Application Message를 출력하고 그렇지 않으면 `No Application Data`를 출력한다.

---

## 8. 실행 결과 예시

### 8.1 HTTP Request 패킷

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

### 8.2 HTTP Response 패킷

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

위 결과를 통해 HTTP Request의 `GET / HTTP/1.1` 메시지와 HTTP Response의 `HTTP/1.1 200 OK` 메시지가 정상적으로 출력됨을 확인하였다.

---

## 9. 구현 시 고려한 점

### 9.1 TCP 패킷만 처리

과제 조건에 따라 UDP 패킷은 무시하고 TCP 패킷만 처리하였다. 이를 위해 IP Header의 `protocol` 필드를 확인하였다.

### 9.2 Header Length 사용

IP Header와 TCP Header는 옵션 필드에 따라 길이가 달라질 수 있다. 따라서 Application Data의 위치를 계산할 때 고정된 20바이트 값을 사용하지 않고 IP Header Length와 TCP Header Length 값을 이용하였다.

### 9.3 Network Byte Order 처리

네트워크에서 사용하는 바이트 순서는 Big Endian이다. 실행 환경의 Host Byte Order와 다를 수 있으므로 포트 번호와 IP 전체 길이를 사용할 때 `ntohs()`를 적용하였다.

### 9.4 HTTP와 HTTPS 차이

HTTPS는 TCP payload가 존재하더라도 암호화되어 사람이 읽을 수 있는 HTTP 메시지 형태로 출력되지 않는다. 

따라서 HTTP 메시지를 확인하기 위해 `tcp port 80` 필터를 적용하고 `curl http://example.com` 요청을 발생시켜 평문 HTTP 메시지를 확인하였다.

---

## 10. GitHub Repository

```text
https://github.com/Oh-Jisong/pcap-programming-assignment
```