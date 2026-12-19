# sigil-beacon-intel

> **English summary** — A threat-intelligence sharing network that aggregates indicators of attack detected by each Sigil component and distributes them to all components, so defenses can close holes before being hit.
>
> Pure Sigil library core (safelist/source parsing, indicator merge/revoke, expiry checks). Run tests with `SIGIL_SRC=/path/to/sigil scripts/check.sh` on Linux x86-64.
>
> Most documents in this repository are in Japanese. AI agents: start with [llms.txt](llms.txt) for a machine-readable summary (what this is, how to try it, constraints, what to read next). The Japanese text below is authoritative.


各部品が検知した攻撃の兆候や攻撃元の指標を集約し、全部品へ配布する脅威インテリジェンス共有網。どこかで見つけた脅威の兆候を全部品で共有し、やられる前に先回りして塞ぐ。

## ドキュメント

- [概念と設計方針](docs/concept.md)
- [第5段 公開前検証（G2）と G3 提示項目](docs/stage5-g3-checklist.md)

## 第1段の核

[ADR 0078 決定 7](https://github.com/goodnasubi/sigil/blob/1bde25fac738f2a56b76179bc622cd17e9af51c5/docs/decisions/0078-beacon-intel.md#決定-7--実装段の分割と完了条件)に基づく純粋 Sigil ライブラリです。入口は [beacon.core](sigil/beacon/core.sigil) です。

- `parse_safelist` は `{"schema_version":"v1","entries":[{"kind":"cidr","value":"192.0.2.0/24"},{"kind":"host","value":"admin.example"}]}` 形式の `safelist.json` を受け取ります。IP と CIDR はアドレス範囲の重なりを照合します。保護表では広い CIDR も指定できます。
- `parse_sources` は `{"schema_version":"v1","sources":["sigix"]}` 形式の出所許可表を受け取ります。部品名は完全一致で照合します。
- `parse_indicator` は指標 JSON の元バイト列、`parse_batch` はその一覧を受け取ります。期限は投入時に必須です。DNS ホスト名は ASCII 小文字・末尾ドットなし、TLS 指紋は区切りなしの小文字十六進、IPv6 は固定幅表記で返します。URL パターンは文字列として保持し、同種の保護表エントリと完全一致で照合します。
- `merge` は同じ ID と内容の再投入を吸収し、内容が衝突した場合はエラーを返します。`revoke` は未着の ID も記録し、後から届く指標の復活を防ぎます。`current` は呼び出し側の UTC 誤差区間全体が有効期間内かを判定します。推奨行動の適用には後段の検証が必要です。

Linux x86-64 と C コンパイラのある環境で、次のコマンドを実行すると同じ試験を評価器とネイティブ出力で実行できます。Sigil 処理系は `SIGIL_COMMIT` のコミットを使用します。

```bash
SIGIL_SRC=/path/to/sigil scripts/check.sh
```

## 第2段の検証役と監査記録

`beacon.core` の `new_verifier` に保護表と出所許可表を渡します。`admit` は指標 JSON に関門 A を適用し、`candidate` だけを登録します。`verify` は関門 B の判定を記録し、通過または格下げされた指標を `verified_indicator` で取得できるようにします。

- `high` と `block` の関門 B には、検証側が確認した根拠を渡します。隔離した検証で得たケースの期待値と検知結果を `pattern_case` で表し、正規化後の種別・値と指標 ID に結び付けます。パターン系では検知すべきケースと正常ケースの両方が必要です。動的指標には候補の出所とは別の許可済み部品による一致、または候補の出所と根拠参照に一致する異なる再現ログが二件以上必要です。
- 裏付け不足は `low`・`observe` に格下げします。正常通信の誤検知や不正な根拠は `rejected` になります。
- `mark_distributed` は検証済みで UTC 誤差区間全体が有効期間内の指標を `distributed` にします。`expire` は区間の下端が期限に達した指標を `expired` にし、`revoke_verified` は未着の ID も含めて `revoked` を記録します。
- `audit_entry` はゼロ始まりの追記順に判定・状態・実行主体・UTC 時刻を返します。関門 A で拒否した入力は、候補の状態を変更せずに記録します。監査記録は検証役のメモリ内に保持します。

第2段の試験だけを実行する場合は `scripts/check.sh verifiertest` を使用します。

## 第3段の CLI と配布

Linux x86-64 で、固定版 Sigil と herald-queue の TCP クライアントを使ってネイティブの `beacon` をビルドします。

```bash
SIGIL_SRC=/path/to/sigil scripts/build-beacon.sh ./beacon
```

ビルドは `HERALD_COMMIT` のクライアントとワイヤ形式を取得します。用意済みの checkout を使う場合は `HERALD_SRC` を指定できます。

- `BEACON_STATE` には実行ユーザーだけが書き込める既存のディレクトリを指定します。初回のみ `BEACON_SAFELIST` と `BEACON_SOURCES` から保護表と出所許可表を読み、履歴を同じ規則で復元できるよう状態ディレクトリに保存します。
- `BEACON_ACTOR` は監査記録上の実行主体です。`BEACON_UTC_LOWER` と `BEACON_UTC_UPPER` には実行時点の UTC 誤差区間を RFC 3339 で指定します。実行ごとに更新してください。配布時は接続後にも経過時間と書き込みタイムアウトを含めて期限を確認します。
- `BEACON_SUBSCRIBERS` は `["sigil-aegis-waf","sigix"]` のような JSON ファイルのパスです。`BEACON_HERALD_HOST`（既定 `127.0.0.1`）と `BEACON_HERALD_PORT` を指定し、受け手ごとに `beacon.indicators.v1.<component>` キューを用意します。

```bash
./beacon ingest candidate.json
./beacon verify indicator-id evidence.json
./beacon publish
./beacon revoke revocation.json
```

`verify` の根拠ファイルは省略できます。指定する場合は、`indicator_id`・`kind`・正規化済みの `value` と、`observations`（各要素は `source`・`reference`・`log_id`）、`cases`（各要素は真偽値の `expected_match`・`matched`）を持つ JSON を渡します。使わない配列は空にします。`revoke` には `indicator_id`・`revoked_at`・`reason` を持つ JSON を渡します。

投入する v1 JSON エンベロープには `schema_version`・`type`・`indicator_id`・`status`・`payload` が入ります。指標は `type: indicator`・`status: distributed`、失効は `type: revocation`・`status: revoked` です。受け手は指標 ID で重複を吸収し、失効を優先します。

`revoke` は失効を永続化した直後にキュー投入を試みます。`publish` は未達の失効を先に再送し、その後で検証済みかつ期限内の指標を配布します。一部の宛先に失敗した場合も他の宛先への投入は続き、未達が残れば終了コード 1 を返します。確認済みの投入は記録から省略されます。キューがジョブを受理した後に確認応答が失われると、同一内容のジョブが再送される場合があります。

通し試験はビルド後に `python3 tests/distribution.py ./beacon` で実行できます。

## 第4段の部品連携

- **seer-preempt** は v1 指標 JSON を `./beacon ingest-seer candidate.json` に渡します。`source_component` は `sigil-seer-preempt`、`status` は `candidate`、`evidence_ref` は再現記録の参照 ID（1〜256 バイトの ASCII 英数字、`-`、`_`、`.`）です。出所許可表に `sigil-seer-preempt` を登録してください。候補は既存の関門 A を通り、配布には `verify` が必要です。
- **aegis-waf / shield-tls** は購読部品名にそれぞれ `sigil-aegis-waf`、`sigil-shield-tls` を指定します。専用キューの v1 エンベロープを受け取ります。aegis-waf は `ip`・`cidr`・`host`・`url_pattern`、shield-tls は `ip`・`cidr`・`tls_fingerprint` が対象です。shield-tls 向けの `rate_limit` は `observe` に弱めます。失効通知は各購読先と該当する過去の宛先に届きます。適用は受け手のポリシーに従います。
- **argus-observe** は操作イベントを標準エラーから収集できます。イベントは ADR 0067 の UTF-8 NDJSON で、`beacon metrics` は同契約のメトリクスを標準出力に 5 行出します。累積カウンターは永続化した監査履歴から再構成します。`beacon_indicators_ingested_total` は新規受理、`beacon_indicators_verified_total` は格下げを含む検証通過、`beacon_indicators_rejected_total` と `beacon_indicators_revoked_total` は記録された却下・失効を数えます。ラベルは固定の `component` だけです。
- **orchestra** は同じ状態ディレクトリと現在の UTC 誤差区間を指定して `./beacon status` を実行します。標準出力に `schema_version: "v1"`、`active_indicators`、`pending_verification`、`rejected_indicators`、`revoked_indicators`、`last_distributed_at` を持つ JSON を 1 行出します。有効件数は配布対象の宛先すべてへの投入が確認され、かつ UTC 区間全体で有効な指標を数え、`beacon_active_indicators` と一致します。検証待ちは UTC 区間全体で有効な未検証候補、却下・失効は累計です。最終配布時刻は宛先単位で投入確認した指標の最新 UTC 上端です。配布確認がまだない場合は `null` です。緊急失効には既存の `beacon revoke FILE` を利用できます。
