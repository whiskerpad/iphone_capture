# iphone_capture

## Overview (English)

Use an iPhone camera as a webcam for a Windows PC with **Safari only**. No app is installed on the iPhone.

- A small Python server on the PC creates a local certificate authority, so Safari can use the camera over HTTPS.
- Live video over WebRTC (about 1080p / 30 fps; 4K selectable), plus still-image transfer.
- Add the receiving page to OBS as a Browser source, then use the OBS Virtual Camera in Zoom, Teams, etc.
- Control the iPhone camera from the PC page (start/stop, capture, front/back, resolution, microphone).
- Works over the same Wi-Fi or over USB (iPhone Personal Hotspot).

Requirements: Windows PC with Python 3.8+, iPhone with Safari, and OBS Studio if you use it as a camera in other apps. The documentation is in Japanese.

### Blog post (in Japanese) / ブログ記事

- [Using an iPhone as a Windows webcam: no app, OBS support, free](https://survivor2026fire.com/2026/09/24/iphone-webcam-windows-no-app/) — iPhoneをWindowsのWebカメラにする方法【アプリ不要・OBS対応・無料】

---

iPhoneのSafariだけで、iPhoneのカメラをWindows PCの「Webカメラ」として使うためのツールです。iPhoneにアプリは入れません。

- 静止画の転送（高解像度撮影・カメラロールから送信）
- リアルタイム映像（WebRTC、1080p/30fps目安、4K選択可）
- OBSの「ブラウザ」ソース → 仮想カメラで Zoom / Teams などから使用

## 必要なもの
- Windows PC ＋ Python 3.8以上
- iPhone（Safari）。PCと同じLAN（Wi-Fi）か、USBのインターネット共有で接続
- 他アプリのカメラにする場合は OBS Studio

## 使い方
1. `start.bat` をダブルクリック → ブラウザに受信ページとQRが2つ出る
2. **初回のみ**: QR「1. 証明書」をiPhoneで読み、プロファイルをインストール
   - 設定 → 一般 → VPNとデバイス管理 でインストール
   - 設定 → 一般 → 情報 → 証明書信頼設定 で「iPhone Capture Local CA」をオン
   - **必ずオンにしてから撮影ページを開く**。インストールしただけでは信頼されず、「接続はプライベートではありません」と表示されます。警告を無視して進んでもカメラは動きません（読み込みが続くだけ）
   - 「未署名」の警告は自作証明書のため表示されます（正常）
3. **毎回**: QR「2. 撮影ページ」を読み、「カメラを開始」
   - PCに複数のネットワークがある場合は、受信ページの「QRのアドレス」でiPhoneと同じネットワーク（Wi-Fiなど）を選んでからQRを読む
4. 確認: 受信ページのリンク `http://127.0.0.1:8765/cam?stats=1`

### OBSで使う
1. ソース「＋」→「ブラウザ」
2. URL `http://127.0.0.1:8765/cam`、幅1920・高さ1080、カスタムフレームレート30
3. プロパティ下部（スクロールした先）の「表示されていないときにソースをシャットダウン」「シーンがアクティブになったときにブラウザの表示を更新」はオフ（既定のまま）
4. 他アプリで使うときは「仮想カメラ開始」→ カメラに「OBS Virtual Camera」を選択

受信ページ（`/cam`）は同時に1か所だけ開いてください。

### PCからiPhoneのカメラを操作する
受信ページ（start.batで開くページ）の「iPhoneの操作」から、iPhoneの撮影ページを操作できます。iPhoneで撮影ページを開いたままにしておく必要があります（画面ロックやSafariが裏に回ると操作できません）。

- カメラの開始・停止、静止画の撮影（iPhoneの映像解像度で `captures/` に保存）
- 背面／前面の切替、画質（720p / 1080p / 4K）、マイクのオン／オフ
- ズーム・ライト（iPhone・iOSのSafariが対応している場合だけ操作できます。非対応なら「非対応」と表示）

「高解像度で撮影」（iPhoneの標準カメラを使う撮影）はiPhone側の操作が必要なため、PCからはできません。
初回の「カメラを開始」はiPhoneで押してください（カメラの許可を求められるため）。

### 有線（USB）で使う
iPhoneをUSB接続し、インターネット共有をオンにしてから `start.bat` を起動し、受信ページの「QRのアドレス」で 172.20.10.x（Apple Mobile Device Ethernet）を選びます。iTunes または Appleデバイスアプリが必要です。インターネット共有が使えない契約・SIMなしの端末では使えません。

接続経路は受信ページ・iPhoneの撮影ページ・`/cam?stats=1` に「USB有線 / Wi-Fi / 有線LAN / iPhoneのインターネット共有(Wi-Fi)」などと表示されます（USB有線のときは青色）。リアルタイム映像と静止画・プレビューは別々に表示されます。

### マイク音声も送る
- iPhoneの撮影ページの「マイク: オフ（押すとオン）」を押すと、映像と一緒にマイク音声を送ります（初期状態はオフ）。
- OBSではブラウザソースのプロパティで「OBSで音声を制御する」にチェックを入れると、音声ミキサーに表示されます。
- **OBSの仮想カメラは映像だけ**です。Zoom・Teamsのマイクとして使う場合は、VB-CABLE などの仮想オーディオデバイスを入れ、OBSの「オーディオの詳細プロパティ」で音声モニタリングを有効にして、モニター出力先（設定 → 音声 → モニタリングデバイス）を仮想オーディオデバイスにし、Zoom側でそれをマイクに選んでください。
- PCのスピーカーから音を出すと、iPhoneのマイクが拾ってハウリングすることがあります。確認用の `/cam?stats=1` をChromeで開くときも同様です（自動再生の制限で無音になったときは画面をクリック）。

### 受信ページの画面
- iPhoneの撮影ページがつながっている間は、接続用QRを隠します（右上の「接続用QRを表示」でいつでも出せます）。
- 左に現在の映像、右に「iPhoneの操作」と前回の取得画像、下に `captures/` のサムネイル（新しい順、60枚ずつ）を1画面に並べます。
- サムネイルまたは前回の取得画像をクリックすると、Windowsの**ペイント**で開きます（ペイントが無い場合は既定のアプリ）。この操作は受信ページをこのPC（`127.0.0.1`）で開いているときだけ使えます。

## 仕組み
- iPhoneのSafariはHTTPSでないとカメラを使えないため、ローカルCAを自動生成して `certs/` に保存し、iPhoneに信頼させます（QR 1）。
- ローカルCAには Name Constraints を付けており、LAN内のIP（10/8・172.16/12・192.168/16・100.64/10・127/8）と localhost 以外の証明書は発行できません。旧版の証明書は起動時に自動で作り直されるので、iPhoneでQR 1から入れ直してください。
- 映像は `getUserMedia` → WebRTC（H.264優先、上限 5/10/25Mbps）。SDPの受け渡しは同じPythonサーバーが行います（STUNなし＝LAN内専用）。
- URLのキーは起動ごとに変わります。`/cam` はPC自身（127.0.0.1）からのみキー不要。

## うまくいかないとき
- 「キーが一致しません」と出る → 古いタブのURLか、前回のサーバーが残っている。黒い画面を閉じて `start.bat` を再実行
- iPhoneから届かない → WindowsファイアウォールでPython（とOBS）のプライベートネットワークを許可
- iPhoneを縦に持つと縦長映像。16:9にするなら横向き

## ファイル
| ファイル | 内容 |
|---|---|
| `capture_server.py` | サーバー本体（標準ライブラリ＋`cryptography`） |
| `start.bat` / `open_page.bat` | 起動とブラウザ表示 |
| `qrcode.js` | QR Code Generator for JavaScript（Kazuhiko Arase, MIT License） |

`certs/`（秘密鍵を含む）と `captures/`（撮影画像）はリポジトリに含めません。

## セキュリティについて
- iPhoneにルート証明書（iPhone Capture Local CA）をインストールします。`certs/ca.key` を持つ人は、この証明書で信頼されるHTTPS証明書を作れます。
- 被害を抑えるため、証明書は Name Constraints でLAN内のIPと `localhost` に限定しています（外部サイトのなりすましには使えません）。
- `certs/` フォルダは第三者に渡さない・公開しないでください。不要になったら iPhone の「設定 → 一般 → VPNとデバイス管理」からプロファイルを削除してください。

## 免責事項
- 本ツールは個人が趣味で作成したものです。動作・安全性・継続的な保守は保証しません。利用は自己責任でお願いします。
- 本ツールの利用により生じたいかなる損害（機器の不具合、データの消失、情報漏えい等）についても、作者は一切の責任を負いません。
- 撮影時は、写る人の肖像権やプライバシーに配慮してください。
- Apple、iPhone、Safari は Apple Inc. の、Windows、Teams は Microsoft Corporation の、Zoom は Zoom Communications, Inc. の商標です。OBS Studio、Camo などその他の名称も各権利者の商標です。本ツールはこれらの企業・団体とは関係ありません。
