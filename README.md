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
