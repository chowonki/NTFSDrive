# NTFS Drive

Mac에서 Windows용 NTFS 디스크(USB 메모리, 외장 디스크)를 **읽고 쓸 수 있게** 해 주는 앱입니다.
macOS의 FSKit 파일 시스템 확장으로 동작하며, NTFS 읽기·쓰기 엔진은 처음부터 새로 작성했습니다(ntfs-3g, macFUSE 불필요).

## 설치

**설치 pkg(권장)**: `NTFSDrive-<버전>.pkg`를 열고 관리자 암호를 입력합니다. 앱을 ‘응용 프로그램’ 폴더에 넣고,
디스크 유틸리티의 포맷 목록에 **‘NTFS (NTFS Drive)’**도 함께 추가합니다. 업데이트할 때도 같은 pkg를 실행하면 됩니다.

**dmg**: `NTFSDrive-<버전>.dmg`를 열고 **NTFS Drive**를 ‘응용 프로그램’ 폴더로 끌어 놓습니다.
(이때는 앱에서 포맷 버튼을 처음 누를 때 관리자 암호를 받아 포맷 목록을 추가합니다.)

설치 후 앱을 열면 안내가 나옵니다.

1. **확장 켜기(필수)**: 앱의 ‘시스템 설정 열기’를 누르면 **파일 시스템 확장 프로그램** 목록이 열립니다. **NTFS Drive**를 켭니다.
2. **전체 디스크 접근 권한(검사 기능용)**: 시스템 설정 › 개인정보 보호 및 보안 › 전체 디스크 접근 권한에서 NTFS Drive를 켭니다.

그다음부터는 NTFS 디스크를 꽂으면 자동으로 읽기·쓰기로 연결됩니다.

## 앱에서 할 수 있는 것

- 연결된 NTFS 디스크 목록, 읽기·쓰기 / 읽기 전용 상태, 남은 공간
- 연결 · 연결 해제 · 꺼내기 · Finder에서 열기
- **검사**: 디스크를 잠시 연결 해제하고 MFT, 클러스터 비트맵, 디렉터리 인덱스, 링크 수를 읽기만 하며 확인합니다.
  문제가 있으면 다시 연결하지 않으니, Windows에서 `chkdsk /f`로 고치세요.
- **NTFS로 포맷**: 디스크 유틸리티에서 합니다. 창 오른쪽 위 버튼(또는 디스크 줄 메뉴의 ‘디스크 유틸리티에서 다시 포맷…’)을
  (설치 pkg로 설치했다면 바로 디스크 유틸리티가 열립니다. dmg로 설치했다면) 처음 누르면 관리자 암호를 받아 디스크 유틸리티의 포맷 목록에 **‘NTFS (NTFS Drive)’**를 추가하고(`/Library/Filesystems/ntfsdrive.fs`)
  디스크 유틸리티를 엽니다. 디스크를 고르고 ‘지우기’에서 그 포맷을 고르면 됩니다. 앱을 업데이트하면 한 번 더 묻습니다.
  Windows `format`과 같은 구조(NTFS 3.1, 4KB 클러스터, 1KB 파일 레코드)로 만듭니다.
  터미널: `sudo newfs_fskit -t ntfsdrive -v 이름 /dev/diskNsM`

## 제거

dmg 안의 **NTFS Drive 제거.pkg**(또는 `NTFSDrive-Uninstall-<버전>.pkg`)를 실행하면 NTFS Drive로 연결된 디스크를 연결 해제한 뒤
앱과 확장, 디스크 유틸리티의 NTFS 포맷, 앱 설정을 지웁니다. 디스크의 파일은 건드리지 않습니다.

## 읽기 전용으로 연결되는 경우

디스크를 안전하게 보호하려고 다음 경우에는 쓰지 않습니다.

- Windows ‘빠른 시작’이 켜져 있거나 최대 절전 상태로 끈 디스크
- 안전하게 꺼내지 않아 검사가 필요한 디스크(dirty 표시)
- Windows 저널($LogFile)에 처리되지 않은 내용이 남은 디스크

Windows에서 `chkdsk`를 실행한 뒤 ‘시스템 종료’로 끄면 다시 쓸 수 있습니다.

## 지원하지 않는 것

- 압축(NTFS 압축)·스파스 파일에 쓰기 (읽기는 가능)
- 암호화(EFS) 파일
- 조각이 매우 많아 파일 레코드 하나에 들어가지 않는 파일(attribute list)의 이름 바꾸기·일부 삭제

## 개발

```
swift build                       # NTFSCore + ntfscli
.build/debug/ntfscli <이미지> check
.build/debug/ntfscli <이미지> format [이름] [클러스터 크기]   # 이미지 파일을 NTFS로 포맷
cd FSExtension && INSTALL=1 ./build-app.sh            # 서명 빌드 후 /Applications에 설치
cd FSExtension && NOTARIZE=1 ./build-app.sh           # 공증본 zip·dmg·설치 pkg·제거 pkg
```

- `Sources/NTFSCore` — NTFS 엔진 (읽기, 쓰기, 인덱스, 할당, 검사)
- `FSExtension/Ext` — FSKit 확장
- `FSExtension/Host` — 앱 화면
- `tools/` — 스트레스·경계 시험 스크립트

요구 사항: macOS 26 이상.
