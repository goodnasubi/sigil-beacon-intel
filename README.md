# sigil-beacon-intel

各部品が検知した攻撃の兆候や攻撃元の指標を集約し、全部品へ配布する脅威インテリジェンス共有網。どこかで見つけた脅威の兆候を全部品で共有し、やられる前に先回りして塞ぐ。

## ドキュメント

- [概念と設計方針](docs/concept.md)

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
