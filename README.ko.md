# Sara 중계 서버

[English](README.md) · 한국어

중계 서버가 있으면 Sara 휴대폰 앱이 어디서든 SaraOS 컴퓨터의 Sara와 대화할 수 있어요. 포트포워딩은
필요 없어요. 휴대폰과 컴퓨터가 둘 다 중계 서버로 나가서 연결하고, 중계 서버는 그 사이에서 메시지를
전해 줘요. 메시지는 휴대폰과 컴퓨터 사이에서 종단 간 암호화돼서 중계 서버는 암호문만 다뤄요.
메시지를 저장하지 않고, 누가 접속했는지 기록하지도 않아요.

따로 고르지 않으면 SaraOS는 공식 중계 서버를 써요. 연결이 내가 관리하는 기기로만 지나가게 하고 싶으면
직접 운영하세요.

- Rust 바이너리 하나로 돌아가요. 데이터베이스와 Docker는 필요 없어요.
- Linux x86_64·arm64에서 돌아가요. SaraOS에서는 `sara-relay-server` 패키지로 설치해요.
- 휴대폰이 HTTPS(`wss://`)로 닿을 수 있는 주소가 필요해요. 보통 도메인을 써요.

바이트 단위의 동작은 [PROTOCOL.md](PROTOCOL.md)에 있어요.

## 설치

### SaraOS에서

```sh
sudo pacman -S sara-relay-server
sudo systemctl enable --now sara-relay-server
```

### 다른 Linux 기기에서

1. [최신 릴리스](https://github.com/sara-os-org/sara-relay-server/releases/latest)에서
   `sara-relay-server-<arch>-linux.tar.gz`를 받아요.
2. 이 저장소에서 GitHub가 빌드한 파일인지 확인해요:
   `gh attestation verify sara-relay-server-x86_64-linux.tar.gz --repo sara-os-org/sara-relay-server`
3. 압축을 풀고 설치해요:

   ```sh
   tar -xzf sara-relay-server-x86_64-linux.tar.gz
   cd sara-relay-server-x86_64-linux
   sudo install -Dm755 sara-relay-server /usr/bin/sara-relay-server
   sudo install -Dm644 packaging/systemd/sara-relay-server.service /etc/systemd/system/sara-relay-server.service
   sudo install -Dm644 packaging/sysusers.d/sara-relay-server.conf /etc/sysusers.d/sara-relay-server.conf
   sudo install -Dm640 packaging/config /etc/sara-relay-server/config
   sudo systemd-sysusers
   sudo systemctl enable --now sara-relay-server
   ```

## 밖에서 닿게 하기 (HTTPS)

휴대폰은 인터넷으로 접속하니 HTTPS가 필요해요. `/etc/sara-relay-server/config`에서 아래 중 하나를
고르고 `sudo systemctl restart sara-relay-server`로 다시 시작하세요.

- **인증서 자동 발급**: 도메인의 DNS를 이 기기로 향하게 하고 443 포트를 열어 둔 뒤
  `SARA_RELAY_DOMAIN=relay.example.com`을 적어요. `SARA_RELAY_ACME_EMAIL`은 적지 않아도 돼요.
  그러면 중계 서버가 Let's Encrypt 인증서를 직접 받고 갱신해요.
- **가진 인증서 쓰기**: `SARA_RELAY_TLS_CERT`, `SARA_RELAY_TLS_KEY`,
  `SARA_RELAY_LISTEN=0.0.0.0:443`을 적어요. 인증서를 갱신한 뒤에는
  `sudo systemctl reload sara-relay-server`를 실행해요.
- **리버스 프록시 뒤에 두기**: `SARA_RELAY_LISTEN=127.0.0.1:8765`는 그대로 두고
  `SARA_RELAY_TRUSTED_PROXIES=127.0.0.1`을 적은 뒤, 프록시가 WebSocket을 이 주소로 넘기게 해요.
  예시는 [Caddy](packaging/examples/Caddyfile), [nginx](packaging/examples/nginx.conf)에 있어요.
  중계 서버가 주소를 남기지 않으니 프록시의 접속 기록도 꺼 두세요.

공개 주소에서는 암호화하지 않은 `ws://`로 열리지 않아요.

## 컴퓨터 연결하기

기본 설정에서는 초대한 컴퓨터만 받아요.

1. 중계 서버 기기에서 한 번 쓰는 초대 코드를 만들어요. 7일 동안 쓸 수 있고, `--days N`으로 바꿀 수 있어요.

   ```sh
   sudo -u sara-relay sara-relay-server invite
   ```

2. SaraOS의 **설정 → AI → 모바일 기기 → 중계 서버**에 `wss://relay.example.com`과 코드를 넣어요.
   그 컴퓨터는 계속 쓸 수 있게 되고 코드는 사라져요. 휴대폰에는 코드가 필요 없어요. 연결 QR을 스캔할
   때 주소를 함께 받아요.

어느 컴퓨터든 쓰게 하려면 `SARA_RELAY_REGISTRATION=open`, 새 컴퓨터를 더 받지 않으려면 `closed`로
적어요.

## 관리

| 할 일 | 명령 |
|---|---|
| 연결된 컴퓨터 보기 | `sudo -u sara-relay sara-relay-server mailboxes` |
| 하나 빼기 | `sudo -u sara-relay sara-relay-server revoke <id 앞 8자 이상>`. 지금 열려 있는 연결까지 끊으려면 `sudo systemctl restart sara-relay-server` |
| 기록 보기 | `journalctl -u sara-relay-server` (시작, 오류, 15분마다 합계 한 줄) |
| 업데이트 | 새 바이너리를 설치하고 `sudo systemctl restart sara-relay-server`. 연결된 휴대폰은 알아서 다시 접속해요. |
| 지우기 | `sudo systemctl disable --now sara-relay-server`, 위에서 설치한 파일과 `/var/lib/sara-relay-server`를 지워요 |

여기서 컴퓨터를 빼면 그 컴퓨터가 이 중계 서버를 못 쓰게 될 뿐이에요. 어느 휴대폰이 컴퓨터에 닿을 수
있는지는 컴퓨터(설정 → AI → 모바일 기기)에서 정해요. 중계 서버는 정하지 않아요.

## 중계 서버가 보는 것과 남기는 것

- **연결 중에 보는 것**: IP 주소, 연결 시각, 메시지 크기, 메시지 길을 찾는 무작위 메일함·세션 ID.
  주소는 접속 횟수 제한에만 쓰고 메모리에만 둬요.
- **보지 못하는 것**: 메시지, 키, 휴대폰이 누구인지, 알림 토큰.
- **디스크에 남기는 것**: 설정, 받아 준 컴퓨터의 ID(`invite`·`closed`), 아직 안 쓴 초대 코드(해시),
  `SARA_RELAY_DOMAIN`을 쓰면 인증서.
- **기록**: 합계만 남겨요 (연결, 거절, 이어진 쌍 수).

## 개발

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
cargo run -- serve            # ws://127.0.0.1:8765, 초대 방식 (SARA_RELAY_STATE_DIR로 상태 폴더 지정)
```

릴리스는 "Release" 버튼으로만 해요 (`.github/workflows/release.yml`).

## 라이선스

MIT. Sara 휴대폰 앱은 이 저장소에 들어 있지 않아요.
