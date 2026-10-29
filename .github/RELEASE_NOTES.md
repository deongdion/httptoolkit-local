완전 로컬 전용 HTTP Toolkit 빌드.

- 결제/구독/계정 없음, 모든 Pro 기능 잠금 해제
- UI 앱 내장 + 로컬 서빙 (외부 서버 통신 없음)
- Sentry/Posthog 텔레메트리 제거, 자동 업데이트 비활성
- 브랜드 색상: #0A96FB (파랑)

| 파일 | 대상 |
| --- | --- |
| `*.exe` / `*-win-x64.dev.zip` | Windows x64 (설치형 / 포터블) |
| `*-x64.dmg` | macOS Intel |
| `*-arm64.dmg` | macOS Apple Silicon |
| `*linux-x64*` | Linux x64 (AppImage/deb/rpm/zip) |
| `*linux-arm64*` | Linux ARM64 (AppImage/deb/rpm/zip) |

미서명 빌드입니다. 첫 실행 시 OS 보안 경고가 뜨면 직접 허용해야 합니다.

이 릴리즈는 `v*` 태그 푸시 시 GitHub Actions가 자동으로 빌드해 만듭니다.

원본 프로젝트: https://github.com/httptoolkit/httptoolkit-desktop (AGPL-3.0).
유용하게 쓴다면 원작자 후원을 권장합니다: https://github.com/sponsors/pimterry
