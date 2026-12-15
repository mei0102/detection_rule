# AI SOC統合版：既存業務置き換え全体概要

作成日: 2026-12-15  
位置づけ: 既存SOC業務全体を置き換えるAI SOCの全体概要。各業務の置き換え詳細は今後詰めるため、本書は手を動かし始めるための骨格を示す。

---

## 0. 結論

AI SOCは調査だけではない。既存業務全体を対象にする。

対象業務は次の9つである。

1. トリアージ
2. アラート対応
3. 新規アラートの作成
4. 既存検知ルールのチューニング
5. ルールカバレッジ評価
6. 脅威情報を用いた脅威分析
7. WAFブロックリストの提供
8. スレッドインテリジェンス／脅威インテリジェンス
9. 通知レポート、月次レポートの記載

前提は次の通り。

- SOARは置かない
- 監視と相関はSplunk／Splunk ES
- 端末検知と封じ込めはMicrosoft Defender for Endpoint（MDE）
- 脅威インテリジェンスはGoogle Threat Intelligence（GTI）、urlscan.io等
- 通知と承認はTeams／Outlook等のMicrosoft製品
- 正式報告書はWord／PDFを生成し、Boxへ保管する
- AI実行基盤はMicrosoft Foundry、またはPi／Hermes Agent／OpenClaw等のOSSハーネスを候補とする
- セッション管理、tool実行、再開、圧縮などの汎用部分は既存ハーネスに任せる
- 自分たちはSOCの専門知識、判定基準、証拠形式、承認条件、評価方法に集中する
- 人間承認が必要な場所を最初から決める
- ログ量と費用は前提条件として扱う

設計原則は次の1文に集約できる。

**エージェントは判断案を作る。skillは専門知識と手順を持つ。決定的処理は収集・計算・生成・配布を行う。ハーネスは権限・順序・承認・記録・費用を制御する。**

---

## 1. 全体像

```text
入力
  Splunk ES notable / MDE alert / 脅威情報 / ルール改善要求 / 月次集計要求
        ↓
ハーネス制御
  業務種別の判定、セッション作成、権限、tool許可、費用上限、承認待ち
        ↓
担当エージェント
  ├─ トリアージ／アラート対応担当
  ├─ 検知エンジニアリング担当
  ├─ 脅威インテリジェンス／脅威分析担当
  ├─ WAFブロックリスト担当
  └─ レポート担当
        ↓
skill参照
  製品知識、調査手順、判定基準、顧客固有ルール、報告様式
        ↓
決定的tool実行
  Splunk MCP、MDE、GTI、urlscan、Python集計、Word/PDF生成、Box保存
        ↓
証拠・成果物
  判定案、ルール案、coverage評価、ブロックリスト、報告書
        ↓
検証担当
  証拠不足、矛盾、誤検知、影響範囲、外部送信可否を確認
        ↓
人間承認
        ↓
確定・配布・反映
  静観／保留／エスカレーション、ルール投入、WAF反映、顧客通知、月次報告
```

Google Agentic SOCの3分割は、運用モデルの参考として使う。ただし既存業務に合わせ、実際は次の5担当に分ける。

| 担当エージェント | 対応業務 |
|---|---|
| トリアージ／アラート対応担当 | トリアージ、アラート対応 |
| 検知エンジニアリング担当 | 新規アラート作成、チューニング、ルールカバレッジ評価 |
| 脅威インテリジェンス／脅威分析担当 | 脅威情報を用いた脅威分析、スレッドインテリジェンス |
| WAFブロックリスト担当 | WAFブロックリストの提供 |
| レポート担当 | 通知レポート、月次レポート |
| 検証担当 | 全業務共通の品質ゲート |

エージェントを増やすこと自体が目的ではない。業務ごとに、入力、出力、権限、承認条件が違うため分ける。

---

## 2. 何をskillにし、何を決定的処理にし、何をハーネスで制御するか

### 2.1 skillに入れるもの

skillは、AIに渡す専門知識と手順である。熟練アナリストの頭の中にある判断を、文書としてコード化する。

- Splunk ES、SPL、CIM、datamodel、RBAの知識
- MDE、Advanced Hunting KQL、AIR、端末隔離条件の知識
- NDR、FW、Proxy、DNS、IdP、mail、cloudの調査手順
- アラート種別ごとの確認順序
- 静観／保留／エスカレーションの判定基準
- 新規ルール作成時の設計基準、命名規則、MITRE対応
- チューニング時の誤検知分析手順、suppression条件
- coverage評価の観点、優先順位付け基準
- 脅威分析の観点、顧客環境への関連性判定
- WAFブロックリストの採用基準、除外条件、有効期限
- 脅威インテリジェンスの評価基準、confidence、decay
- 通知レポート、月次レポートの様式と記載基準
- 顧客固有の資産重要度、例外、通知先、承認者

skillはGitで管理し、変更にはレビューと評価を必須にする。

### 2.2 決定的処理にするもの

決定的処理は、同じ入力に対して同じ結果を返す処理である。LLMに任せず、Python、Azure Functions、Power Automate、Splunk saved search等で実行する。

- notable、アラート、ルール、ログ、資産情報の取得
- GTI、urlscan等の外部照会とキャッシュ
- IOC正規化、重複排除、allowlist照合
- timeline生成、entity抽出、集計、統計計算
- SPL／KQLの構文検証、backtest、性能測定
- coverage台帳の計算
- WAFブロックリストの形式変換、重複排除、期限切れ除去
- Word／PDF生成、Box保存、Teams／Outlook通知
- 必須項目、出典、取得失敗、承認状態のチェック
- 個人情報、機密情報のマスキング
- 費用、実行時間、結果件数の上限チェック

### 2.3 ハーネスで制御するもの

ハーネスは、エージェントを安全に動かすための制御基盤である。

- 業務種別ごとのセッション作成と状態管理
- エージェントごとのskill適用範囲
- tool許可リストとread-only／write権限の分離
- 顧客テナント分離
- 調査フロー、承認フロー、差し戻しフローの順序固定
- 外部送信禁止条件の強制
- Splunkクエリ、外部API、token、実行時間の上限
- 証拠、判定、承認、tool実行の監査ログ
- 失敗時の保留、再試行、エスカレーション
- モデル、skill、ルールの版管理と回帰評価

既存OSSハーネスに任せるのは、セッション管理、tool実行、再開、圧縮、subagent起動などの汎用部分である。SOC固有の権限、承認、証拠、費用統制は自分たちで薄く被せる。

---

## 3. 業務別概要

### 3.1 トリアージ

**目的**  
アラートの優先順位と初動要否を決める。

**入力**  
Splunk ES notable、MDE alert、urgency、資産重要度、ユーザ情報、過去notable。

**エージェントの仕事**  
関連情報を集め、既知の誤検知パターンと照合し、優先順位案と初動案を作る。

**skill**  
トリアージ基準、資産重要度、既知誤検知、顧客固有例外、エスカレーション条件。

**決定的処理**  
notable取得、重複排除、グルーピング、資産・ID lookup、過去事例検索、GTI照会。

**ハーネス制御**  
対象顧客、参照可能index、クエリ上限、外部送信可否、承認要否。

**出力**  
優先順位、初動案、静観／保留／エスカレーション候補、根拠。

**人間承認**  
低リスク定型は事後監査、高影響または低信頼は事前承認。

**最初に手を動かすこと**  
トリアージ基準を表にし、過去notableへ当てはめて一致率を測る。

### 3.2 アラート対応

**目的**  
関連ログを調査し、重大度を判定し、静観／保留／エスカレーションを決める。

**入力**  
トリアージ結果、ナレッジ、Splunkログ、資産情報、MDE情報、pcap、外部調査結果。

**流れ**

```text
トリアージ結果
  → ナレッジ参照
  ⇄ 関連ログ調査（Splunk MCP、資産情報、MDE、GTI、urlscan、条件付きpcap）
  → 重大度判定案
  → 検証
  → 人間承認
  → 静観／保留／エスカレーション
```

**エージェントの仕事**  
仮説生成、追加調査提案、重大度判定案、根拠説明、推奨アクション案。

**skill**  
アラート種別ごとの調査手順、横展開確認、反証手順、重大度判定基準、封じ込め提案条件。

**決定的処理**  
ログ収集、entity pivot、timeline生成、外部照会、証拠JSON化、報告書生成。

**ハーネス制御**  
read-only tool許可、pcap取得条件、クエリ上限、承認ゲート、証拠記録。

**出力**  
重大度、判定理由、証拠一覧、未確認範囲、推奨アクション。

**人間承認**  
静観確定、エスカレーション通知、封じ込め、顧客通知の前に承認する。

**最初に手を動かすこと**  
代表アラート1種類について、調査手順と証拠項目を固定し、過去事例で回す。

### 3.3 新規アラートの作成

ここでいう新規アラート作成は、新規検知ルール／correlation searchの作成を指す。

**目的**  
新しい脅威、脆弱性、攻撃手法、顧客要求に対して検知ルールを作る。

**入力**  
脅威情報、MITRE technique、対象ログ、既存ルール、顧客環境、誤検知許容度。

**エージェントの仕事**  
検知ロジック案、SPL／KQL案、MITRE対応、想定誤検知、backtest観点を作る。

**skill**  
Splunk ESルール設計、CIM、datamodel、RBA、命名規則、severity設定、throttling、suppression設計。

**決定的処理**  
構文検証、backtest、発火数集計、クエリ性能測定、既存ルールとの重複確認。

**ハーネス制御**  
本番投入禁止、PR経由、レビュー必須、検索負荷上限、版管理。

**出力**  
ルール案、backtest結果、想定発火数、誤検知見込み、投入条件。

**人間承認**  
ルール本番投入前に承認する。

**最初に手を動かすこと**  
既存ルール1本を題材に、設計書、SPL、backtest結果の形式を固定する。

### 3.4 既存検知ルールのチューニング

**目的**  
誤検知を減らし、見逃しを増やさず、検索負荷を適正化する。

**入力**  
ルール発火履歴、notable disposition、誤検知理由、suppression履歴、検索性能。

**エージェントの仕事**  
誤検知パターンの分類、チューニング案、suppression案、影響評価案を作る。

**skill**  
誤検知分析手順、良性パターンの見分け方、suppression条件、期限管理、RBA調整。

**決定的処理**  
発火数集計、誤検知率計算、変更前後backtest、検索負荷測定。

**ハーネス制御**  
変更はPR経由、suppressionには理由・期限・承認者を必須化、巻き戻し可能にする。

**出力**  
チューニング案、変更前後比較、見逃しリスク、適用条件。

**人間承認**  
本番反映とsuppression追加の前に承認する。

**最初に手を動かすこと**  
誤検知が多いルール上位を出し、理由分類の形式を作る。

### 3.5 ルールカバレッジ評価

**目的**  
どの攻撃手法、資産、ログソースが検知できていて、どこが死角かを評価する。

**入力**  
既存ルール一覧、MITRE ATT&CK、資産一覧、ログソース状態、backtest結果、誤検知率。

**エージェントの仕事**  
coverage gapの抽出、優先順位付け、新規ルール候補、ログ不足の指摘。

**skill**  
MITRE対応、検知可能性の判断、資産重要度、ログソース健全性、優先順位基準。

**決定的処理**  
coverage台帳計算、ルールとMITREの対応付け、ログ欠損検出、集計。

**ハーネス制御**  
評価版管理、根拠記録、対象顧客範囲、未評価と対象外の区別。

**出力**  
coverage台帳、gap一覧、優先順位、推奨ルール、必要なログ。

**人間承認**  
リスク受容と優先順位の最終判断は人間が行う。

**最初に手を動かすこと**  
MITRE × 資産重要度 × ログソース × ルール有無の台帳を作る。

### 3.6 脅威情報を用いた脅威分析

**目的**  
外部脅威情報が自組織・顧客環境に関係するか、影響範囲はどこかを分析する。

**入力**  
GTI、urlscan、脆弱性情報、攻撃者情報、IOC、顧客資産、過去ログ。

**エージェントの仕事**  
関連性判定、影響範囲推定、retro hunt仮説、推奨対応案、顧客説明案を作る。

**skill**  
脅威分析観点、顧客環境理解、脆弱性優先順位、KEV／EPSSの読み方、影響範囲の切り分け。

**決定的処理**  
IOC抽出、資産照合、過去ログ検索、脆弱性照合、集計。

**ハーネス制御**  
外部送信統制、顧客情報の最小化、出典記録、承認前配布禁止。

**出力**  
関連性、影響資産、確認済み範囲、未確認範囲、推奨対応。

**人間承認**  
顧客通知と対応方針の前に承認する。

**最初に手を動かすこと**  
脅威情報1件を題材に、関連性判定とretro huntの手順を固定する。

### 3.7 WAFブロックリストの提供

**目的**  
悪性IP、domain、URL等をWAFへ提供できる形式で、誤ブロックを避けて出す。

**入力**  
GTI評価、urlscan結果、攻撃ログ、既存ブロックリスト、allowlist、顧客例外。

**エージェントの仕事**  
候補の採用理由、除外理由、影響範囲、期限案を説明する。

**skill**  
ブロック採用基準、共有IPやCDNの扱い、顧客例外、有効期限、解除条件。

**決定的処理**  
IOC正規化、重複排除、allowlist照合、形式変換、期限切れ除去、差分生成。

**ハーネス制御**  
本番反映前の承認、反映範囲、巻き戻し、監査ログ、顧客別分離。

**出力**  
追加候補、削除候補、理由、期限、影響見込み、差分ファイル。

**人間承認**  
WAF本番反映前に承認する。事前承認済み条件に合うものだけ将来自動化を検討する。

**最初に手を動かすこと**  
採用基準、除外基準、期限、差分形式を決める。

### 3.8 スレッドインテリジェンス／脅威インテリジェンス

**目的**  
外部情報を収集・評価し、検知、調査、ブロック、報告へ使える形にする。

**入力**  
GTI、urlscan、脆弱性情報、攻撃者情報、IOC、公開レポート、顧客関連情報。

**エージェントの仕事**  
重要度評価、顧客関連性、IOC抽出、検知候補化、要約、配布案作成。

**skill**  
情報源評価、confidence、severity、decay、顧客関連性、IOC採用基準。

**決定的処理**  
収集、重複排除、正規化、キャッシュ、期限管理、Splunk登録、配布形式変換。

**ハーネス制御**  
外部送信統制、出典記録、顧客別配布範囲、古いIOCの自動失効。

**出力**  
評価済みIOC、脅威要約、検知候補、ブロック候補、顧客向け説明案。

**人間承認**  
顧客配布、ブロック反映、検知ルール化の前に承認する。

**最初に手を動かすこと**  
情報源ごとに、取得項目、評価基準、保存期間、配布先を表にする。

### 3.9 通知レポート、月次レポートの記載

**目的**  
調査結果と月次運用結果を、顧客が読める報告書として出す。

**入力**  
判定結果、証拠JSON、notable集計、対応履歴、ルール変更、coverage評価、脅威分析結果。

**エージェントの仕事**  
要約、重要事象の選定、傾向説明、推奨事項案、報告書下書き。

**skill**  
報告書様式、顧客向け表現、重大度表現、推奨事項の書き方、月次傾向の読み方。

**決定的処理**  
集計、表生成、Word／PDF生成、Box保存、Teams／Outlook通知、版管理。

**ハーネス制御**  
外部送信前承認、顧客別保存先、metadata、hash、配布先確認。

**出力**  
通知レポート、月次レポート、要約、証拠リンク、推奨事項。

**人間承認**  
顧客提出前に承認する。

**最初に手を動かすこと**  
Wordテンプレートと、AIが書く欄、人間が確定する欄を分ける。

---

## 4. 共通基盤

### 4.1 証拠と成果物の形式

業務ごとに成果物は違うが、共通して次を残す。

- 入力：何を対象にしたか
- 事実：何を確認したか
- 出典：どのログ、API、情報源から得たか
- 判断：何を結論としたか
- 理由：なぜそう判断したか
- 反証：別の可能性をどう確認したか
- 未確認範囲：何を見ていないか
- 承認：誰がいつ承認したか
- 版：skill、ルール、モデル、報告書の版

### 4.2 検証担当

検証担当は全業務共通の品質ゲートである。

- 証拠が結論を支えているか
- 代替仮説を確認したか
- 誤検知、誤ブロック、見逃しの可能性はないか
- 顧客影響を過小評価していないか
- 外部送信禁止情報が含まれていないか
- 未確認範囲が明示されているか

生成担当と検証担当は分ける。自分の出力を自分で甘く採点させない。

### 4.3 承認ゲート

| ゲート | 対象 | 方式 |
|---|---|---|
| G0 自動 | read-only収集、集計、下書き作成 | 自動実行、ログ記録 |
| G1 事後監査 | 低リスク定型トリアージ、内部通知、台帳更新 | 自動実行、抽出レビュー |
| G2 事前承認 | 静観確定、顧客通知、ルール投入、suppression、WAF反映 | 人間承認後に実行 |
| G3 強い承認 | 封じ込め、アカウント無効化、端末隔離、外部公表 | 責任者承認 |
| G4 置換不可 | リスク受容、顧客合意、法的判断 | 人間が決定 |

### 4.4 Splunk ESで必要なもの

- Defender incidents、MDE alerts、必要ログの取り込み
- CIM mappingとdatamodel acceleration
- Asset／Identity lookupとpriority
- Correlation search、notable、Incident Review運用
- Risk Based Alerting
- Threat Intelligence Framework
- MITRE annotation
- ES Content Management
- Splunk MCPのread-only roleとクエリguardrail
- ログ欠損、parser異常、取り込み遅延の監視

### 4.5 MDEで必要なもの

- 端末状態、AIR結果、隔離有無の取得
- Advanced Hunting KQLの定型化
- device groupごとのautomation level
- 封じ込め条件と承認条件
- MDE API権限の最小化と監査

### 4.6 ログ量と費用

- MDE全raw telemetryをSplunkへ常時複製しない
- Splunkにはincidents、alerts、相関に必要な選定データ、集計結果を入れる
- 詳細調査は必要なときにMDE Advanced Huntingへ問い合わせる
- 大容量低価値ログは集計、サンプリング、保持短縮を検討する
- correlation searchはtstatsとdatamodelを優先する
- MCPクエリ、外部API、tokenには上限を付ける
- 同じIOCの外部照会はcacheで抑える
- 業務ごとにアラート1件、ルール1本、レポート1件あたりの費用を見る

---

## 5. 手を動かす順番

全体概要は上記の通りだが、実装は一度に全部作らない。ただし調査だけに閉じず、既存業務全体を見ながら、共通部品から作る。

### Step 1: 業務棚卸し

9業務について、入力、出力、担当、承認者、現行手順、所要時間を表にする。

### Step 2: 共通形式を決める

証拠JSON、判定理由、未確認範囲、承認記録、報告書様式を決める。

### Step 3: skillの原案を書く

業務ごとに、熟練者の確認順序と判定基準を文書化する。AIが使えなくても進められる。

### Step 4: 決定的toolを作る

Splunk、MDE、GTI、urlscan、Box、Teamsへの接続と、集計、生成、配布を作る。

### Step 5: 過去事例で評価する

トリアージ、アラート対応、ルール作成、チューニング、coverage、脅威分析、ブロックリスト、レポートの代表事例で、現行手順と比較する。

### Step 6: AIを差し込む

判定案、ルール案、分析案、報告書下書きなど、判断と文章生成の部分へAIを入れる。承認と実行は人間ゲートに残す。

### Step 7: 置き換え範囲を広げる

低リスク定型から全置換し、高影響業務は半置換に留める。各業務の置き換え詳細は、評価結果を見ながら決める。

---

## 6. タスク割り振りの考え方

| 担当 | 主な業務 | 最初の成果物 |
|---|---|---|
| SOCリード | 全体目的、承認条件、優先順位 | 業務棚卸し表、承認ゲート表 |
| トリアージ／対応担当 | トリアージ、アラート対応 | 調査手順、判定基準、証拠項目 |
| 検知エンジニアリング担当 | 新規ルール、チューニング、coverage | ルール設計書、backtest形式、coverage台帳 |
| 脅威インテル担当 | 脅威分析、インテリジェンス、WAF候補 | 評価基準、外部送信ルール、採用基準 |
| WAF／ネットワーク担当 | ブロックリスト提供 | 差分形式、反映手順、巻き戻し手順 |
| レポート担当 | 通知レポート、月次レポート | Word様式、集計項目、承認フロー |
| Splunk担当 | Splunk ES、MCP、SPL、RBA | 定型クエリ、取得項目、費用上限 |
| MDE担当 | MDE、AIR、KQL、封じ込め条件 | 取得項目、automation level表 |
| Python／Azure担当 | 決定的処理、生成、配布 | tool群、証拠JSON、報告書生成 |
| ハーネス担当 | セッション、権限、監査、評価基盤 | ハーネス選定、権限表、監査形式 |
| 評価担当 | 過去事例、正解ラベル、指標 | 評価セット、評価結果 |

---

## 7. 未決定事項

- 実行基盤：Pi／Hermes Agent／OpenClaw／Microsoft Foundryのどれを使うか
- モデル：精度、費用、データ保持、リージョン、学習利用有無
- 対象顧客とテナント分離方式
- 各業務の置き換え範囲と承認条件
- 外部送信ルール
- Splunkライセンス形態と費用上限
- MDEからSplunkへ入れるデータ範囲
- WAF反映方式と巻き戻し手順
- Box保存先、命名規則、metadata、外部共有可否
- 評価セットと成功条件の数値

未決定事項があっても、業務棚卸し、skill原案、証拠形式、決定的tool、評価セットは先に進められる。

---

## 8. ハーネス選定の検討

### 8.1 結論

Google Agentic SOCは、実装基盤ではなく**運用モデルの参照**として使う。実行ハーネスは、用途と運用条件で分けて選ぶ。

現時点の推奨は次の通り。

| 段階 | 推奨 | 理由 |
|---|---|---|
| 設計・PoC | Hermes AgentまたはOpenClaw | skill、subagent、cron、messaging、sessionをすぐ試せる |
| 軽量な組み込み検証 | Pi | 最小構成で、session tree、branch、fork、compaction、extensionを確認しやすい |
| 本番候補 | Microsoft Foundry上のhosted agent | Entra ID、private networking、observability、evaluationなど企業統制に寄せやすい |
| 参照モデル | Google Agentic SOC、NRI AgenticBlue | 業務分割、組織知のskill化、生成役と検証役の分離を真似る |
| 設計参照 | ARTEX、Decepticon | 証拠台帳、coverage台帳、役割別権限、fresh context、middleware統制を真似る |

ただし、PoCで使ったハーネスをそのまま本番へ固定しない。skill、tool、証拠JSON、評価セットを移植可能にし、実行基盤だけ差し替えられる形にする。

### 8.2 選定基準

ハーネスは、次の基準で比較する。

| 基準 | 確認すること |
|---|---|
| session管理 | 業務1件を1セッションとして作成、再開、分岐、終了できるか |
| subagent | 調査担当、検証担当、検知担当などを分離できるか |
| skill管理 | skillの版管理、適用範囲、レビュー、回帰評価ができるか |
| tool統制 | read-only／write分離、tool許可リスト、承認前実行禁止ができるか |
| 顧客分離 | 顧客ごとのデータ、記憶、skill、tool権限を混線させないか |
| 監査 | 入力、tool実行、判定、承認、成果物を再現できるか |
| 承認連携 | Teams等で承認待ち、差し戻し、再開ができるか |
| 費用統制 | token、Splunkクエリ、外部API、実行時間に上限を付けられるか |
| 運用性 | 障害復旧、同時実行、queue、timeout、再試行、監視ができるか |
| 保守性 | fork改造なしで使えるか、更新に追従できるか |
| データ統制 | リージョン、保持期間、学習利用、private networkingを確認できるか |

### 8.3 Google Agentic SOCの位置づけ

Google Agentic SOCは、Google Security Operations上でGeminiを使う運用モデルである。中核は次の3つである。

- Triage and Investigation：アラート調査、脅威インテルによるenrichment、説明付きverdict
- Detection Engineering：脅威プロファイル分析、検知ルール作成・テスト、coverage gap解消
- Threat Hunting：Mandiant、VirusTotal、Googleのインテリジェンスを使った能動的探索

また、証拠収集と推論は動的エージェント、封じ込めなどの高影響アクションは決定論的playbookと組み合わせる考え方が示されている。

本AI SOCでは、Googleの3分割をそのまま実装単位にせず、既存9業務に合わせて5担当＋検証担当へ展開する。

| Googleの分割 | 本AI SOCでの対応 |
|---|---|
| Triage and Investigation | トリアージ、アラート対応 |
| Detection Engineering | 新規アラート作成、チューニング、ルールカバレッジ評価 |
| Threat Hunting | 脅威情報を用いた脅威分析、脅威インテリジェンスの一部 |
| Agentic automation | WAFブロックリスト提供、MDE封じ込め提案、承認付き実行 |
| 追加で必要な業務 | 通知レポート、月次レポート |

Google製品そのものをベースにすると、Google Security Operationsへの移行検討になる。Splunk ES、MDE、Microsoft製品を前提とする本件では、Googleは設計図として使う方が適切である。

### 8.4 Pi

Piは、最小構成のterminal coding harnessである。TypeScript extension、skill、prompt templateで拡張し、interactive、print／JSON、RPC、SDKの実行形態を持つ。

sessionはJSONLの木構造で保存され、branch、fork、clone、compactionを持つ。調査の分岐や、仮説ごとに履歴を分ける用途とは相性がよい。

**向いている用途**

- 軽量な組み込み検証
- session treeとcompactionの挙動確認
- TypeScriptでtoolとextensionを自作する構成
- 自分たちの制御層を厚く作る前提のPoC

**不足しやすいもの**

- SOC業務向けのqueue、承認、顧客分離、監査
- Teams連携、cron、messaging gateway
- 本番運用の監視、権限、費用統制

Piは軽い反面、SOC運用に必要な周辺を自分で足すことになりやすい。基盤開発に寄りたくない場合は、主候補ではなく比較候補に置く。

### 8.5 Hermes Agent

Hermes Agentは、Python製の自律エージェントで、永続メモリ、skill、cron、subagent、messaging gatewayを持つ。session検索、skill生成、skill改善など、学習ループを前提にした設計である。

**向いている用途**

- Python中心でskillとtoolを育てるPoC
- cronによる月次レポート、定期coverage評価、脅威情報収集
- Teams等への通知を含む運用検証
- subagentによる調査担当と検証担当の分離

**注意点**

- skillの自動生成・自動改善は、SOCでは無効化または承認制にする
- 永続メモリは顧客混線の原因になるため、顧客別・業務別に分離する
- 自律性が強い分、tool権限と外部送信統制を先に固める

Hermesは、専門知識コアを育てるPoCには使いやすい。ただし、本番では学習ループを統制下に置く必要がある。

### 8.6 OpenClaw

OpenClawは、gateway、channel、session、subagent spawn、tool policyを持つエージェント基盤である。subagentは独立sessionで動き、結果を依頼元へ返す。tool policyにより、subagentへ渡すtoolを制限できる。

**向いている用途**

- Teams等のchannel連携を前提にした運用検証
- subagent分離とtool policyの検証
- cron、heartbeat、定期実行を含むSOC運用の試作
- 担当エージェントごとにworkspaceとskillを分ける構成

**注意点**

- 汎用パーソナルエージェントとしての表面積が広く、不要なtoolを閉じる作業が要る
- gatewayとchannelの権限設計を誤ると、外部送信や顧客混線のリスクになる
- SOC本番に必要な監査、承認、証拠台帳は別途被せる必要がある

OpenClawは、運用に近い形を早く試す候補である。特に、担当分離、session分離、tool policyの検証に向く。

### 8.7 Microsoft Foundry

Microsoft Foundryは、prompt agentとhosted agentを使い分けられる企業向け基盤である。hosted agentでは、自作コードや既存フレームワークをcontainerとして載せ、managed endpoint、scaling、Entra identity、session state、observabilityを使う想定である。

Toolbox／MCPにより、Splunk、MDE、Box、外部参照をtool化し、認証、統制、版管理を寄せる方向が示されている。tracing、evaluation、Application Insights連携も本番運用に効く。

**向いている用途**

- Microsoft製品前提の本番運用
- Entra ID、RBAC、private networkingを重視する構成
- OSSハーネスや自作エージェントをhosted agentとして載せる構成
- evaluationとobservabilityを最初から組み込む構成

**注意点**

- preview機能の提供状態、リージョン、価格、データ保持を確認する
- Foundry標準機能に寄せすぎると、skillとtoolの移植性が下がる
- Splunk、MDE、GTI、urlscan、Boxとの接続は自作範囲として残る

Microsoft Foundryが必須条件なら、本番はFoundry、PoCはOSSハーネスで検証し、skillとtoolを移植可能にする形が現実的である。

### 8.8 ARTEX／Decepticon／NRIから借りるもの

| 参照元 | 借りるもの | 借りないもの |
|---|---|---|
| ARTEX | 調査グラフ、証拠台帳、coverage ledger、proof level、予算・noise統制 | 攻撃実行そのものの仕組み |
| Decepticon | 役割別権限、fresh context、middlewareゲート、skill検索 | 数百skillと多数専門職の丸ごと導入 |
| Google Agentic SOC | 3中核の業務分割、動的調査と決定論的playbookの分離 | Google Security Operationsへの移行前提 |
| NRI AgenticBlue | 組織知のskill化、生成役と検証役の分離、統制基盤 | 公表数値を自組織の実測として扱うこと |

### 8.9 選定実験

ハーネス選定は、機能表だけで決めない。同じ業務を同じskillとtoolで実行し、比較する。

比較対象は次の3業務とする。

1. トリアージ／アラート対応：証拠収集、判定案、検証、承認待ち
2. 検知ルール作成／チューニング：SPL案、backtest、誤検知評価、PR作成
3. 月次レポート：集計、要約、Word／PDF生成、Box保存、Teams通知

評価項目は、実装工数、session再開、tool統制、承認連携、監査ログ、費用、障害時の挙動、skill移植性とする。

結論として、最初から完璧なハーネスを選ぶより、**skill、tool、証拠形式、評価セットを先に固定し、ハーネスは差し替え可能にする**ことが重要である。

## 9. まとめ

AI SOCは、既存業務全体を置き換える形で作る。

担当エージェントは業務ごとに分ける。skillには専門知識と判定基準を入れる。決定的処理は収集、計算、生成、配布を担う。ハーネスは権限、順序、承認、記録、費用を制御する。

自分たちが注力すべきは、汎用ハーネスの再発明ではなく、SOCの専門知識をskill化し、証拠と評価で品質を担保し、人間承認を残すべき場所を決めることである。

## 参考

- Google Agentic SOC: https://cloud.google.com/solutions/agentic-soc
- Google Security Operations agents: https://cloud.google.com/blog/products/identity-security/detecting-and-containing-powered-threats-with-google-security-operations-agents
- Pi documentation: https://docs.pi.dev/latest/how-pi-works
- Microsoft Foundry Agent Service: https://learn.microsoft.com/en-us/azure/foundry/agents/overview
- Microsoft Foundry capability reference: https://learn.microsoft.com/en-us/azure/foundry/concepts/capability-reference
- OpenClaw sub-agents: https://openclaw-ai.com/en/docs/tools/subagents
- NRIセキュア AgenticBlue: https://www.nri-secure.co.jp/blog/agenticblue
- NRIセキュア AI SOC: https://www.nri-secure.co.jp/blog/ai-soc
