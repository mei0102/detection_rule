# PROXY-021 Git HEAD取得後に複数オブジェクトへの200応答

**検知概要：** 外部サイトの.git/HEADをGETした後、10分以内に同じリポジトリの異なるGitオブジェクト3件以上へ200応答を受けた社内端末を探す。

**検知意図：** 設定ファイルの存在確認から、Gitの履歴・コードをたどる取得へ進んだ可能性を調べる。

**過検知予想：** 承認済み診断、GitのHTTP公開・ミラー取得、演習。200を返す偽エラーページも残る。

|判断の目安|内容|
|---|---|
|**重要度**|**P2：通常調査**|
|重要度の理由|メタデータ取得と複数オブジェクトへの応答が揃うが、本文の実体と利用目的は未確認。|
|ルールの役割|Forward Proxyで社内端末から外部への取得を調査。社内Webサーバーへの受信検知ではない。|
|発報したら|端末利用者・診断承認・対象サイトの所有者・保存された応答の実体を確認。|
|疑いを強める追加証拠|未承認の取得ツール、取得物内の機密コード・秘密情報、その情報を使った後続操作。|
|検知価値の評価|中（設計判断）。実ログ・発報数・TP/FP・負荷は不明。|

|項目|内容|
|---|---|
|対象ログ|Proxy|
|必要フィールド|_time, log_type, src_ip, dest_zone, url, http_method, http_status, content_type, bytes_in|
|ATT&CK 戦術|[TA0043 Reconnaissance](https://attack.mitre.org/tactics/TA0043/)|
|技法 → サブ技法|[T1593 Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593/) → [T1593.003 Code Repositories](https://attack.mitre.org/techniques/T1593/003/)|
|検索|15分窓／5分間隔／5分遅延。直前のHEAD応答から10分以内を相関。|
|既存との差|PROXY-020は15分に2種類以上の設定探索。本案はGit単独の取得順序・異なるオブジェクト数・応答条件を使い、送信元＋URLのscheme/authority＋リポジトリパス＋HEAD時刻で集約。|
|参考情報の時期|確認2026-11-30。11月28日公開の個人記事からGit仕様・公開実装へ確認を進めた。新しい攻撃キャンペーンの観測ではない。|

HTTPSでは完全なURLパスと応答ヘッダーの記録が必要。src_ipは元クライアント、dest_zoneは組織定義のexternal、bytes_inは要求単位の受信量とする。取得可否は未確認。公開コードからの情報探索という対応候補であり、攻撃目的や対象リポジトリの認可状態はProxyだけでは判定しない。

## 汎化

- 脅威固有の指標：固定ドメイン・ツール名・既知ハッシュなし。
- 共通する実装パターン：HEADファイルの確認から、SHA-1形式のloose objectを複数取得する。
- 長期利用できる攻撃行動：公開状態のGitデータをたどり、標的のコードや過去の情報を収集する。
- 今回採用する条件と理由：GET/200、受信量>0、記録済みの非HTML Content-Type、HEAD→3種類以上のオブジェクト。単発探索・再試行のみの通信を区別する。
- 採用しない条件と理由：固定User-Agent、大容量必須、本文内の秘密情報。小さいオブジェクトや未知ツールを除外せず、未取得の本文を前提にしない。

## 検知意図と限界

- 検知できること：同一の取得元・リポジトリで、HEADの後に複数のオブジェクト形式URLへ応答が返った流れ。
- 検知できないこと：応答が本物のGitオブジェクトか、完全な復元や秘密情報取得に成功したか、認証・認可の有無。
- 意図的に検知しないこと：packのみ、SHA-256形式、HEADなし、非200、Content-Type欠落、Proxyを通らない通信。
- 想定される回避方法：要求の分散・低速化、HEADの反復による集約分断、URLの多重符号化、取得元や接続先表記の変更。

## 誤検知

- 主な正常動作：承認済み診断・演習、.gitパスを公開した正規のdumb HTTP取得。
- 誤検知を識別する追加情報：利用者、端末プロセス、診断の対象・時間帯、応答本文・Content-Type設定、対象所有者。
- 改善方法：確認済みの端末・対象リポジトリ・承認期間と照合する案。本文のGit形式確認は別の証拠。
- 除外が必要な場合の対象と根拠：承認された上記の組のみ。ドメイン全体やcurl/gitの一律除外はしない。
- 改善により新たに生じる検知漏れ：承認端末・公開ミラーの悪用や、本文記録のない取得。

## SPL

- 現行SPL：なし（新規）。
- 提案SPL：

```spl
index=detection_lab log_type="proxy" dest_zone="external"
    http_method="GET" http_status=200 earliest=-20m@m latest=-5m@m
| where bytes_in>0 AND len(src_ip)>0
    AND len(content_type)>0 AND content_type!="-"
    AND NOT match(content_type,"(?i)^[[:space:]]*(text/html|application/xhtml[+]xml)([;[:space:]]|$)")
| rex field=url "(?i)^(?<url_scheme>https?)://(?<url_authority>[^/?#@]+)(?<raw_path>/[^?#]*)"
| eval origin=lower(url_scheme)."://".lower(url_authority),
       decoded_path=urldecode(raw_path)
| rex field=decoded_path "^(?<repo_root>.*?/)[.]git/(?<git_resource>HEAD|objects/[0-9a-f]{2}/[0-9a-f]{38})$"
| where len(origin)>0 AND len(repo_root)>0
| eval head_time=if(git_resource="HEAD",_time,null())
| sort 0 _time
| streamstats time_window=10m
      last(head_time) as head_seen
    by src_ip origin repo_root
| where git_resource!="HEAD"
    AND _time>head_seen AND _time-head_seen<=600
| stats dc(git_resource) as distinct_objects
        count as object_requests
        sum(bytes_in) as received_bytes
        min(_time) as first_object_seen
        max(_time) as last_object_seen
    by src_ip origin repo_root head_seen
| where distinct_objects>=3
    AND last_object_seen>=relative_time(now(),"-10m@m")
| eval rule_id="PROXY-021", attack_id="T1593.003",
       risk_object=src_ip, risk_object_type="system",
       risk_score=40, severity="medium"
```

範囲の注意：200・非HTML・受信量ありでも、コード復元・秘密情報漏えい・社内端末の侵害を証明しない。

- 差分：PROXY-020で対象外のGitだけの取得を、順序とオブジェクトの重複なし件数で補う。同じ活動の両ルール発報は二重加点しない。
- index、sourcetype、製品固有フィールドの置換箇所：index/log_typeを実収集条件へ置換しsourcetypeで限定。urlは絶対URL、content_typeは応答ヘッダー、http_statusは数値、bytes_inは個々の要求への受信量。CONNECTトンネル全体の量を使わない。
- 想定負荷：中。15分のURL抽出と候補の時刻ソートがあり、実測なし。
- 負荷を抑える工夫：外向きGET/200と応答条件を先に限定し、.git候補だけをソート。lookup・マクロ・joinなし。

## Splunk ES設定案

- 実行間隔：5分。
- earliest/latest：-20m@m / -5m@m。最終オブジェクト応答が最後の5分にある組のみ出力。
- trigger：結果行数>0。Risk/Notableの応答アクションは別設定。
- suppression/throttling：初期無効。継続取得は窓の重なりで再発報し得るため、導入時にrule_id・src_ip・origin・repo_root・head_seenの組を評価。
- severity：medium。
- risk score：40（未検証の相対値）。
- risk object／type：src_ip / system。共有NAT・上位ProxyのIPと端末を混同しない。
- security domain：network。
- notable title：PROXY-021 Git HEAD取得後に複数オブジェクトへの200応答。
- drilldown：同じsrc_ip・origin・repo_rootでhead_seenから10分の要求を表示し、応答内容と業務承認を確認。

## 閾値

- 初期値：直前のHEAD応答後600秒以内に、異なるSHA-1形式オブジェクト3件以上。
- 根拠：同一パスの再試行だけでは満たさない小規模な連続取得の設計値。3件は完全復元や悪性を保証しない。
- 高感度設定：オブジェクト1件以上とする案。単発診断も増えるため未適用。
- 標準設定：本文SPL。
- 低誤検知設定：本文がGit形式と確認できた取得を別途裏付ける案。本文取得が未確認のため未適用。
- ベースライン取得方法：担当者が同じ集約軸で承認診断・正規ミラー・それ以外を分類。正常分布・削減率は不明。

## 人が評価すべき点

- 採用判断に必要な確認事項：完全URL・応答単位の各フィールド、元クライアント識別、ログ時刻の精度と意味、正規Git公開。
- 不足データ：実ログ、復号範囲、端末・診断台帳、応答実体、発報数・TP/FP。
- 最大のリスク：正規取得と未承認取得の混同。HEAD反復で件数が分かれ、同時刻・先行オブジェクトは数えない。
- 推奨判断：調査サーチ。
- 推奨理由：既存の複数種類探索からGitだけの連続取得へ観測を広げるが、目的・内容の判断は人の確認が必要。

URLは1回デコードし、パスの大小文字を保持する。既定ポート省略・末尾ドット・別名ホストやHTTP/HTTPSの切替は統合しない。オブジェクトの重複要求は件数閾値を増やさないが、受信量には含まれる。

## 参考文献

- [Left the .git folder on your server? Anyone can download your code](https://ihsanalapsi.dev/articles/exposed-git-directory?lang=en) — Ihsan Alapsi、2026-11-28。HEAD確認とGitメタデータ公開の説明を入口に、引用先のGit公式仕様へ確認を進めた。記事の再利用ライセンスは未確認、本文・コードは転載しない。
- [Git Internals — Git Objects](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects) — Pro Git / Scott Chacon・Ben Straub。SHA-1の先頭2文字をディレクトリ、残り38文字をファイル名とするloose object配置の原典。ページ公開日未特定、2026-11-30確認。説明のみ参照。
- [gitrepository-layout](https://git-scm.com/docs/gitrepository-layout) — Git project。HEAD・objects・packの役割を確認。公開日未特定、同日閲覧。本案はloose objectのみを扱う。
- [git-dumper: git_dumper.py](https://github.com/arthaud/git-dumper/blob/master/git_dumper.py) — Maxime Arthaudほか、MIT License（Copyright 2017）。HEADの応答確認からobjects配下を取得する実装を読取り。公開・最終更新日は本確認では特定せず、同日閲覧。実行・コード転載・外部サイトへの取得試行は行っていない。
- [Git HTTP protocol](https://git-scm.com/docs/http-protocol) — Git project。正規のdumb/smart HTTP転送を確認し、HTTP経由の取得自体を不正としない根拠に使用。公開日未特定、同日閲覧。
- [T1593.003 Code Repositories](https://attack.mitre.org/techniques/T1593/003/) — MITRE、更新2026-05-12。公開コードの情報探索と、非公開・内部リポジトリからのCollectionを区別。本案は外部公開データへの探索候補として配置する。
