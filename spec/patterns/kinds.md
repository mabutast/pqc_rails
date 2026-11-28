# 壊し方の種類（pqc_rails の追加分）

最後に読んだ fix の commit：908c690

| 種類 | 例 | 由来 |
|---|---|---|
| 例外の種類を変える（呼び出し側の rescue の対象外にする） | `raise PqcRails::Error, "..." if kem_ciphertext.nil?` → ガードが無く `NoMethodError`。壊し方は `raise PqcRails::Error` → `raise RuntimeError`。rescue して投げ直す時に、元の型（`raise e.class, ...`）を親の型（`raise PqcRails::Error, ...`）に戻す形も含む | pqc_rails c1d2891（kem_ct の無い暗号文で、ActiveRecord の復号エラーではなく NoMethodError が漏れた）、03224e4（旧鍵の世代を読む時に SeedOnlyKeyError が PqcRails::Error に戻った） |
| フレームワークが呼ぶメソッドを消す | `def key_length = EnvelopeCipher::KEY_LENGTH` → 定義が無い | pqc_rails c1d2891（ActiveRecord::Encryption が呼ぶ key_length・iv_length が無く NoMethodError） |
| 前の値の引き継ぎを消す（既定値で上書きする） | `configure(primary_key: existing_config_value(:primary_key), ...)` → `configure(...)`（未指定が nil で上書きされる） | pqc_rails a362a53（install! が既存の primary_key などを nil に戻した） |
| メモ化を消す（呼ぶたびに新しいオブジェクトを返す） | `@public_tags ||= Properties.new` → `{}`（書き込んだ値が次の呼び出しで消える。8112ec2 は、普通の Hash では短い名前への置き換えも通らなかった） | pqc_rails 8112ec2（store_key_references を有効にしても鍵の参照が残らなかった） |
| 引数の配列をシェルの文字列にする | `sh!("cmake", "-S", src_dir, "-B", BUILD_DIR)` → `sh!("cmake -S #{src_dir} -B #{BUILD_DIR}")`（壊し方は `system(*cmd)` → `system(cmd.join(" "))`） | pqc_rails e9ab3f0（インストール先のパスに空白があると liboqs のビルドが失敗した） |
| 鍵の導出を通さない・入力を1つ外す | `hkdf(shared_secret + authentication_key, info)` → `shared_secret`（共有鍵をそのまま AES 鍵にする）、または `hkdf(shared_secret, info)`。info・追加認証データから用途（record / session）を外す形も含む | pqc_rails db3f113（公開鍵だけで、正しく復号できる暗号文を作れた）、6a53d05（DB の値をセッションの Cookie として渡すと読めた） |
| 後始末（ゼロ埋め・解放）を消す | `ensure pointer&.clear`（SecretBuffer.with）→ 消す。`SecretBuffer.wipe(raw)` → 消す | pqc_rails c212139・ac2c3b2（liboqs に渡した秘密の領域が、使い終えた後も残った）、3aa3810（Base64 から戻したバイト列を消していなかった） |
| 戻り値の文字コード・型を変える | `return clear_text.force_encoding(Encoding::UTF_8)` → `return clear_text`（BINARY のまま返す） | pqc_rails eca261b（復号した日本語の値が BINARY で返った） |
| 元の領域を返す（コピーを作らない） | `copy(blob, 4, n)` → `blob.byteslice(4, n)`（切り出した値が元のバイト列と領域を共有する） | pqc_rails 3aa3810（取り出した秘密鍵が元の領域と共有され、後でゼロ埋めしても残った） |
| 確かめる前に使う（処理の順番を入れ替える） | 長さの確認より前にコピーする（確認の順番を後ろにずらす） | pqc_rails 7ee3546（長さが足りない時も秘密鍵のコピーを作ってしまった） |
| 公開してよい一覧を、伏せる一覧にする（一覧に漏れた値が出る） | `return "[FILTERED]" unless PUBLIC_MEMBERS.include?(name)` → `return "[FILTERED]" if SECRET_MEMBERS.include?(name)`（伏せる一覧から1つ抜くと、その秘密が出る。壊し方では、抜いた値が生の値で出るよう表示の行も添える） | pqc_rails 1378750（伏せる秘密を列挙していたため、後から増える秘密のメンバーを伏せられない作りだった。漏れの前に直した） |
| 例外の原因（cause）を残す | `raise invalid_key_error(raw), cause: nil` → `raise invalid_key_error(raw)`（rescue 中の送出は元の例外を cause に付け、そのメッセージの秘密も報告に出る） | pqc_rails 99da34f（鍵の値の先頭4バイトを長さとして読んだ数が、BlobPacking のエラーのメッセージとして cause から出た） |
| 案内・説明の文言を、誤った対象を指す形に戻す（危ない使い方へ誘う） | 拒否の例外の案内「鍵は credentials・環境変数に置き、EnvCredentials を持たせる」→「to store a key pair, use PqcRails::KeySource.encode」（`encode` は秘密鍵を含む文字列を作るので、案内どおりキャッシュに入れると鍵が残る）。壊し方は、正しい案内に誤った案内を足す・正しい案内を消す | pqc_rails（0.7.0 の Marshal の拒否の案内が、秘密鍵をそのまま含む KeySource.encode を指していた） |
| 候補を絞る条件を消す（全部の鍵・値で試す） | `try_keypairs(msg, CiphertextFormat.legacy_keypairs(keypairs))` → `try_keypairs(msg, keypairs)`（旧形式を、認証鍵を持つ鍵でも試す） | pqc_rails e86760b（旧形式の値を、認証鍵を持つ鍵でも復号した） |
| 対象の一覧から1つ抜く | `[ActiveRecord::KeyProvider.new, *ActiveRecord::KeyProvider.configured]` → `[ActiveRecord::KeyProvider.new]`。`KEY_NAMES` から `pqc_record_key` を抜く | pqc_rails b8af38c・16637bf（DB と同じ鍵かを、設定した key_provider と install! の key_provider で比べていなかった）、47198db（生成器がセッションの鍵だけを作った） |
| 変わりうる値をメモ化する（1回目の結果を使い回す） | `configured_record_public_keys` → `@configured_record_public_keys ||= ...`（スレッドやブロックで変わるコンテキストの結果を覚える） | pqc_rails b7c2387（with_encryption_context の中で鍵が変わっても、前の結果で判定した） |
| 比べる前のそろえ（`.b`・正規化）を消す | `public_keys.map(&:b).include?(public_key.b)` → `public_keys.include?(public_key)`（文字コードが違うと同じバイト列が一致しない） | pqc_rails b7c2387（公開鍵の文字コードが違うと、同じ鍵と判定できなかった） |
| nil と空の区別を変える | `env_value.nil?` → `env_value.to_s.empty?`（空の環境変数を未設定として扱う）、またはその逆 | pqc_rails 11216d3（空の環境変数を未設定として扱い、実行時の KeySource.fetch と食い違った） |
| 部分の更新を全体の書き直しにする | `content + additions.to_yaml.delete_prefix("---\n")` → `parsed.merge(additions).to_yaml`（コメント・日付の値が消える・読めない） | pqc_rails 11216d3（生成器が credentials のコメントを消し、日付の値で止まった） |
| 確かめる範囲を一部に狭める | `parse(updated) == parse(original).merge(additions)` → `additions.all? { \|k, v\| parse(updated)[k] == v }`（足した値だけを確かめ、既存の値の変化を見逃す） | pqc_rails 04f2bab（末尾改行の無いブロックスカラーに追記して、既存の値が変わった） |
| 想定内の例外の rescue を消す | `rescue ConnectionNotEstablished, NoDatabaseError` → 消す（DB の無い環境で status が止まる） | pqc_rails 3870807（イメージのビルドなど DB の無い所で status が失敗した） |
| 直列化で書き出す中身を絞る定義を消す | `def marshal_dump = @key_source` → 消す（読み込んだ鍵ペアごと Marshal される） | pqc_rails e1a491f（レコードを Rails.cache に入れると、属性ごとの key_provider が覚えた秘密鍵も書き出された） |
| 渡された引数を書き換える（写しを作らない） | `options = options.dup; options.delete(:keypair)` → `options.delete(:keypair)`（呼び出し側が持ち続けるハッシュから値が消える） | pqc_rails 1bb2924（Rails のミドルウェアの設定から鍵とアルゴリズムが消え、status が既定のアルゴリズムを報告した） |
| 後始末を ensure から外す（例外の時に残る） | `ensure SecretBuffer.wipe(ikm)` → 正常の時だけ `SecretBuffer.wipe(ikm)`（HKDF が例外を出すと連結した秘密が残る） | pqc_rails 7842ae8（途中の秘密を、例外の時も消すように ensure に移した） |
| 判定できない対象を黙って外す（失敗を安全側に倒さない） | `.reject { \|p\| rails_key_provider?(p) }` → `.select { \|p\| p.respond_to?(:public_keys) }`（比べられない key_provider を除いて「同じ鍵ではない」とする）。任意の要素の欠け（`MissingKeyError`）で判定全体を false にする形も含む | pqc_rails c1dc3db（公開鍵を返さない key_provider を飛ばし、旧形式の Cookie を読んだ）、85df59b（現行のセッション鍵が無いと、旧鍵との比較ごと飛ばした） |
| 型だけで判定する（中身を確かめない） | `provider.is_a?(KeyProvider) && keys.all? { \|k\| k.secret.is_a?(String) }` → `provider.is_a?(KeyProvider)`（Rails のクラスに pqc_rails の鍵を入れた場合を見逃す） | pqc_rails 97452fc（Rails の KeyProvider に入れた pqc_rails の鍵ペアを比べなかった） |
| 検証にならない変換で確かめたことにする | `converted.valid_encoding?` を確かめる → `string.encode(Encoding::UTF_8)` だけ（同じ文字コードへの変換は中身を確かめない） | pqc_rails 799ef8d（UTF-8 と名乗る不正なバイト列が、JSON の例外に値ごと残った） |
| 型の分岐の1つで確かめを飛ばす・変換で重なった値を黙って1つにする | `when Symbol then utf8(value.to_s, top_key)` → `value.to_s`。`raise ... if normalized.size != value.size` → 消す（`to_h` で後のキーが前の値を上書きする） | pqc_rails eb0df00（シンボルだけ UTF-8 の確認を通らず、UTF-8 にそろえて同じになるキーの値が1つ消えた） |
| 同じ値を実行時と違う規則で読む | `raw.split(",")`（実行時と同じ）→ `raw.split(",", -1)`（末尾の空を残して別の判定になる） | pqc_rails 2dee7bc（生成器が、実行時は動く末尾のカンマを空の旧鍵としてエラーにした） |
