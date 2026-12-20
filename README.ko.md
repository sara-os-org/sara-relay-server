# Sara 중계 서버

[English](README.md) · 한국어

중계 서버가 있으면 Sara 휴대폰 앱이 어디서든 SaraOS 컴퓨터의 Sara와 대화할 수 있어요. 포트포워딩은
필요 없어요. 휴대폰과 컴퓨터가 둘 다 중계 서버로 나가서 연결하고, 중계 서버는 그 사이에서 메시지를
전해 줘요. 메시지는 휴대폰과 컴퓨터 사이에서 종단 간 암호화돼서 중계 서버는 암호문만 다뤄요.
메시지를 저장하지 않고, 누가 접속했는지 기록하지도 않아요.

모바일 앱과 공식 중계 서비스는 준비 중이에요. 독립 서버는 아래 방법으로 설치할 수 있어요.

- Rust 바이너리 하나로 돌아가요. 데이터베이스와 Docker는 필요 없어요.
- Linux x86_64·arm64에서 돌아가요.
- 휴대폰이 HTTPS(`wss://`)로 닿을 수 있는 주소가 필요해요. 보통 도메인을 써요.

바이트 단위의 동작은 [PROTOCOL.md](PROTOCOL.md)에 있어요.

## 설치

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
   sudo systemctl daemon-reload
   sudo systemctl enable --now sara-relay-server
   ```

## 밖에서 닿게 하기 (HTTPS)

휴대폰은 인터넷으로 접속하니 HTTPS가 필요해요. `/etc/sara-relay-server/config`에서 아래 중 하나를
고르고 `sudo systemctl restart sara-relay-server`로 다시 시작하세요.

- **인증서 자동 발급**: 도메인의 DNS를 이 기기로 향하게 하고 443 포트를 열어 둔 뒤
  `SARA_RELAY_DOMAIN=relay.example.com`을 적어요. `SARA_RELAY_ACME_EMAIL`은 적지 않아도 돼요.
  `SARA_RELAY_LISTEN=127.0.0.1:8765` 줄을 주석 처리하면 중계 서버가 443 포트에서 Let's Encrypt 인증서를 직접 받고 갱신해요.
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

2. SaraOS의 **설정 → AI → 모바일 기기 → 중계 서버**(같은 설정이 **설정 → 기기 간 공유**에도 있어요)에
   `wss://relay.example.com`과 코드를 넣어요. 그 컴퓨터는 휴대폰 연결과 기기 간 공유 모두 계속 쓸 수
   있게 되고 코드는 사라져요. 휴대폰에는 코드가 필요 없어요. 연결 QR을 스캔할 때 주소를 함께 받아요.

코드는 컴퓨터마다 하나예요. (SaraOS는 휴대폰 연결과 기기 간 공유에 메일함을 하나씩 써요. 먼저 받아들여진
메일함이 다른 하나를 보증해요. `PROTOCOL.md`를 보세요. 0.2.1까지의 중계 서버는 메일함마다 코드가 따로
필요해요.)

**다른 중계 서버에서 이 서버로 옮기기.** 컴퓨터에서 주소만 바꾸면 돼요. 연결한 휴대폰과 내 다른 SaraOS
컴퓨터는 알아서 따라오고, 함께 주고받는 아는 사람에게는 따라올지 물어봐요. 그때 꺼져 있던 기기가 새
주소를 알 수 있게 예전 중계 서버를 한동안(30일이면 충분해요) 켜 두세요.

어느 컴퓨터든 쓰게 하려면 `SARA_RELAY_REGISTRATION=open`, 새 컴퓨터를 더 받지 않으려면 `closed`로
적어요.

## 알림 (선택)

중계 서버는 앱이 꺼진 휴대폰을 깨우는 알림도 보낼 수 있어요 (`PROTOCOL.md`, "Notifications").
내놓는 앱의 자격 증명이 필요해서 앱을 운영하는 사람을 위한 기능이에요. 공식 Sara 앱은 컴퓨터가 어느
중계 서버를 쓰든 공식 알림 서버를 거쳐요. 아래 설정이 없는 중계 서버는 "알림 없음"으로 답하고 예전처럼
동작해요.

1. 표(ticket) 키를 만들고 공개 키를 앱에 넣어요:
   `sudo -u sara-relay sara-relay-server push-key` (`/var/lib/sara-relay-server/push.key`에 써요.
   잃으면 그 키로 만든 표를 못 쓰니 백업해 두세요.)
2. 자격 증명을 `/etc/sara-relay-server/`에 두고(소유자 `root`, 그룹 `sara-relay`, 0640)
   `/etc/sara-relay-server/config`에 더해요:

   ```sh
   # iPhone (APNs): Apple 개발자 계정의 .p8 인증 키
   SARA_PUSH_APNS_KEY=/etc/sara-relay-server/apns.p8
   SARA_PUSH_APNS_KEY_ID=ABC123DEFG
   SARA_PUSH_APNS_TEAM_ID=TEAM123456
   SARA_PUSH_APNS_TOPIC=com.example.sara
   # Android (FCM): Cloud Messaging 권한이 있는 Firebase 서비스 계정 JSON
   SARA_PUSH_FCM_CREDENTIALS=/etc/sara-relay-server/fcm.json
   ```

   파일을 옮기면서 소유자와 권한을 한 번에 맞추려면 예를 들어
   `sudo install -o root -g sara-relay -m 0640 AuthKey_ABC123DEFG.p8 /etc/sara-relay-server/apns.p8`.
   APNs 키 하나로 개발 빌드(sandbox)와 스토어 빌드를 모두 보내요. 어느 쪽인지는 앱이 표에 적으니
   sandbox 설정은 없어요. Firebase 프로젝트 ID는 JSON 파일에서 읽어요. 앱에는 알림 서버 주소
   (`wss://`와 이 중계 서버의 도메인)와 1번의 공개 키가 들어가야 해요. sara-mobile 코어를 쓰면 둘을
   `set_push`에 넘겨요.

3. `sudo systemctl restart sara-relay-server`. 기록에 `notifications on (apns+fcm)`과 공개 키가
   나와요. 키를 바꿀 때는 `push-key /var/lib/sara-relay-server/push2.key`로 새 키를 만들고
   `SARA_PUSH_KEYS=/var/lib/sara-relay-server/push2.key,/var/lib/sara-relay-server/push.key`
   (지금 키가 먼저)로 둔 뒤, 새 키를 넣은 앱을 내고 나중에 옛 키를 빼요.

알림 서버는 아무것도 저장하지 않아요. 요청마다 봉인된 토큰이 함께 오고, 메모리에서 열어 알림 종류와
무작위 참조 번호만 담아 Apple·Google로 보낸 뒤 잊어요.

## 관리

| 할 일 | 명령 |
|---|---|
| 연결된 컴퓨터 보기 | `sudo -u sara-relay sara-relay-server mailboxes` |
| 하나 빼기 | `sudo -u sara-relay sara-relay-server revoke <id 앞 8자 이상>` (그 컴퓨터의 다른 메일함도 함께 빠져요). 지금 열려 있는 연결까지 끊으려면 `sudo systemctl restart sara-relay-server` |
| 기록 보기 | `journalctl -u sara-relay-server` (시작, 오류, 15분마다 합계 한 줄) |
| 알림 키 | `sudo -u sara-relay sara-relay-server push-key`가 공개 키를 보여 줘요 |
| 업데이트 | 새 바이너리를 설치하고 `sudo systemctl restart sara-relay-server`. 연결된 휴대폰은 알아서 다시 접속해요. |
| 지우기 | `sudo systemctl disable --now sara-relay-server`, 위에서 설치한 파일과 `/var/lib/sara-relay-server`를 지워요 |

여기서 컴퓨터를 빼면 그 컴퓨터가 이 중계 서버를 못 쓰게 될 뿐이에요. 어느 휴대폰이 컴퓨터에 닿을 수
있는지는 컴퓨터(설정 → AI → 모바일 기기)에서 정해요. 중계 서버는 정하지 않아요.

## 중계 서버가 보는 것과 남기는 것

- **연결 중에 보는 것**: IP 주소, 연결 시각, 메시지 크기, 메시지 길을 찾는 무작위 메일함·세션 ID.
  접속 횟수는 실행할 때마다 키가 달라지는 해시값으로 메모리에서만 집계해요.
- **보지 못하는 것**: 메시지, 키, 휴대폰이 누구인지. 알림 서버를 겸하는 중계 서버는 알림 하나를
  보내는 동안 휴대폰의 알림 토큰을 메모리에서 열고 어디에도 남기지 않아요. 알림 서버가 아닌 중계
  서버는 토큰을 보지 못해요.
- **디스크에 남기는 것**: 설정, 받아 준 컴퓨터의 ID(`invite`·`closed`), 아직 안 쓴 초대 코드(해시),
  `SARA_RELAY_DOMAIN`을 쓰면 인증서.
- **기록**: 합계만 남겨요 (연결, 거절, 이어진 쌍 수, 보낸 알림 수).
- **알림 서버의 디스크**: 표 키와 APNs·FCM 자격 증명.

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
