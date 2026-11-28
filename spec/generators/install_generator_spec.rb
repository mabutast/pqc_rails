# frozen_string_literal: true

require "tmpdir"
require "active_support/encrypted_file"
require "active_support/encrypted_configuration"
require "pqc_rails/generators/install/install_generator"

RSpec.describe PqcRails::Generators::InstallGenerator do
  around do |example|
    Dir.mktmpdir do |dir|
      @destination_root = dir
      example.run
    end
  end

  def build_credentials(dir)
    key_path = File.join(dir, "master.key")
    File.write(key_path, ActiveSupport::EncryptedFile.generate_key)

    ActiveSupport::EncryptedConfiguration.new(
      config_path: File.join(dir, "credentials.yml.enc"),
      key_path: key_path,
      env_key: "RAILS_MASTER_KEY",
      raise_if_missing_key: true
    )
  end

  def run_generator(credentials)
    fake_app = double("Rails.application", credentials: credentials)
    allow(Rails).to receive(:application).and_return(fake_app)

    original_stdout = $stdout
    $stdout = StringIO.new
    described_class.start([], destination_root: @destination_root)
  ensure
    $stdout = original_stdout
  end

  describe "initializerの生成" do
    it "config/initializers/pqc_rails.rbを生成する" do
      run_generator(build_credentials(@destination_root))

      path = File.join(@destination_root, "config/initializers/pqc_rails.rb")
      expect(File).to exist(path)
      expect(File.read(path)).to include("PqcRails.configure")
    end
  end

  describe "credentialsへの鍵の保存" do
    it "pqc_session_keyをcredentialsに書き込む" do
      credentials = build_credentials(@destination_root)

      run_generator(credentials)

      encoded = credentials.config[:pqc_session_key]
      expect(encoded).to be_a(String)
    end

    it "書き込まれた鍵はKeySource.decodeで有効なHybridKemキーペアに戻る" do
      credentials = build_credentials(@destination_root)

      run_generator(credentials)

      keypair = PqcRails::KeySource.decode(credentials.config[:pqc_session_key])
      expect(keypair.public_key).to be_a(String)
      expect(keypair.secret_key).to be_a(String)
    end

    it "既存のcredentialsの内容を消さずに鍵を追加する" do
      credentials = build_credentials(@destination_root)
      credentials.change { |tmp_path| tmp_path.write({ "existing_secret" => "keep-me" }.to_yaml) }

      run_generator(credentials)

      expect(credentials.config[:existing_secret]).to eq("keep-me")
      expect(credentials.config[:pqc_session_key]).to be_a(String)
    end

    it "pqc_record_keyに認証鍵を持つ有効なキーペアを書き込む" do
      credentials = build_credentials(@destination_root)

      run_generator(credentials)

      keypair = PqcRails::KeySource.decode(credentials.config[:pqc_record_key])
      expect(keypair.public_key).to be_a(String)
      expect(keypair.authentication_key).to be_a(String)
    end

    it "セッションとDBに別の鍵を書き込む" do
      credentials = build_credentials(@destination_root)

      run_generator(credentials)

      expect(credentials.config[:pqc_record_key]).not_to eq(credentials.config[:pqc_session_key])
    end

    it "再実行しても両方の鍵を上書きしない" do
      credentials = build_credentials(@destination_root)
      run_generator(credentials)
      session_key = credentials.config[:pqc_session_key]
      record_key = credentials.config[:pqc_record_key]

      run_generator(reloaded(credentials))

      expect(reloaded(credentials).config[:pqc_session_key]).to eq(session_key)
      expect(reloaded(credentials).config[:pqc_record_key]).to eq(record_key)
    end

    it "セッションの鍵だけがある時は、それを保ってDBの鍵を足す" do
      credentials = build_credentials(@destination_root)
      existing = valid_key
      credentials.change { |tmp_path| tmp_path.write({ "pqc_session_key" => existing }.to_yaml) }

      run_generator(reloaded(credentials))

      expect(reloaded(credentials).config[:pqc_session_key]).to eq(existing)
      expect(reloaded(credentials).config[:pqc_record_key]).to be_a(String)
    end

    it "DBの鍵だけがある時は、それを保ってセッションの鍵を足す" do
      credentials = build_credentials(@destination_root)
      existing = valid_key
      credentials.change { |tmp_path| tmp_path.write({ "pqc_record_key" => existing }.to_yaml) }

      run_generator(reloaded(credentials))

      expect(reloaded(credentials).config[:pqc_record_key]).to eq(existing)
      expect(reloaded(credentials).config[:pqc_session_key]).to be_a(String)
    end

    it "環境変数で設定済みの鍵はcredentialsに書き込まない" do
      credentials = build_credentials(@destination_root)
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with("PQC_RECORD_KEY", nil).and_return(valid_key)

      run_generator(credentials)

      expect(credentials.config).not_to have_key(:pqc_record_key)
      expect(credentials.config[:pqc_session_key]).to be_a(String)
    end

    it "全ての鍵が設定済みならcredentialsを書き換えない" do
      credentials = build_credentials(@destination_root)
      credentials.change do |tmp_path|
        tmp_path.write({ "pqc_session_key" => valid_key, "pqc_record_key" => valid_key }.to_yaml)
      end
      path = File.join(@destination_root, "credentials.yml.enc")
      before = File.binread(path)

      run_generator(reloaded(credentials))

      expect(File.binread(path)).to eq(before)
    end
  end

  describe "既存のcredentialsの扱い" do
    def write_credentials(credentials, content)
      credentials.change { |tmp_path| tmp_path.write(content) }
      reloaded(credentials)
    end

    it "日付の値があっても鍵を足せる" do
      credentials = write_credentials(build_credentials(@destination_root), "expires: 2027-01-01\n")

      run_generator(credentials)

      expect(reloaded(credentials).config[:pqc_record_key]).to be_a(String)
      expect(reloaded(credentials).config[:expires]).to eq(Date.new(2027, 1, 1))
    end

    it "コメントを消さない" do
      credentials = write_credentials(build_credentials(@destination_root), "# aws:\n#   id: 123\nsecret_key_base: abc")

      run_generator(credentials)

      content = reloaded(credentials).read
      expect(content).to include("# aws:\n#   id: 123\nsecret_key_base: abc\n")
      expect(reloaded(credentials).config[:secret_key_base]).to eq("abc")
    end

    it "シンボルのキーで設定済みの鍵を上書きしない" do
      existing = valid_key
      credentials = write_credentials(build_credentials(@destination_root), ":pqc_session_key: #{existing}\n")

      run_generator(credentials)

      expect(reloaded(credentials).config[:pqc_session_key]).to eq(existing)
    end

    it "時刻の値があっても鍵を足し、時刻を保つ" do
      credentials = write_credentials(build_credentials(@destination_root), "rotated_at: 2027-01-01 09:30:00 Z\n")

      run_generator(credentials)

      expect(reloaded(credentials).config[:pqc_record_key]).to be_a(String)
      expect(reloaded(credentials).config[:rotated_at]).to eq(Time.utc(2027, 1, 1, 9, 30))
    end

    it "値が空のキーがある時は書き換えず、知らせて失敗で終了する" do
      content = "pqc_record_key:\n"
      credentials = write_credentials(build_credentials(@destination_root), content)

      output, status = run_capturing(credentials)

      expect(output).to include("pqc_record_key is empty")
      expect(status).to eq(1)
      expect(reloaded(credentials).read).not_to match(/pqc_record_key: \S/)
      expect(reloaded(credentials).read.scan("pqc_record_key").size).to eq(1)
    end

    it "失敗の最後の文は、直し方の載っていない移行の手引きを案内しない" do
      credentials = write_credentials(build_credentials(@destination_root), "pqc_record_key:\n")

      output, _status = run_capturing(credentials)

      expect(output.lines.last.chomp).to eq("pqc_rails cannot use pqc_record_key. Fix the values reported above")
    end

    it "空の環境変数は設定済みとして扱い、credentialsに書き込まず、失敗で終了する" do
      credentials = build_credentials(@destination_root)
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with("PQC_RECORD_KEY", nil).and_return("")

      output, status = run_capturing(credentials)

      expect(output).to include("pqc_record_key is empty")
      expect(status).to eq(1)
      expect(reloaded(credentials).config).not_to have_key(:pqc_record_key)
    end

    it "--pretendではcredentialsを書き換えない" do
      credentials = build_credentials(@destination_root)
      fake_app = double("Rails.application", credentials: credentials)
      allow(Rails).to receive(:application).and_return(fake_app)

      capture_stdout { described_class.start(["--pretend"], destination_root: @destination_root) }

      expect(File).not_to exist(File.join(@destination_root, "credentials.yml.enc"))
    end

    it "rails destroyではcredentialsを書き換えない" do
      credentials = build_credentials(@destination_root)
      fake_app = double("Rails.application", credentials: credentials)
      allow(Rails).to receive(:application).and_return(fake_app)

      capture_stdout { described_class.start([], destination_root: @destination_root, behavior: :revoke) }

      expect(File).not_to exist(File.join(@destination_root, "credentials.yml.enc"))
    end

    it "鍵を足した時に、対象のアルゴリズムを出力で知らせる" do
      credentials = build_credentials(@destination_root)
      fake_app = double("Rails.application", credentials: credentials)
      allow(Rails).to receive(:application).and_return(fake_app)

      output = capture_stdout { described_class.start([], destination_root: @destination_root) }

      expect(output).to include("ML-KEM-768")
    end

    [
      ["末尾改行の無いブロックスカラー", "pem: |\n  line1\n  line2"],
      ["末尾改行の無い|+のブロックスカラー", "pem: |+\n  line1"],
      ["文書の終わりの印がある内容", "a: 1\n...\n"],
      ["フロー形式の内容", "{a: 1}\n"]
    ].each do |name, content|
      it "#{name}は書き換えず、失敗で終了する" do
        credentials = write_credentials(build_credentials(@destination_root), content)
        allow(Rails).to receive(:application).and_return(double("Rails.application", credentials: credentials))
        original_stderr = $stderr
        $stderr = StringIO.new

        expect do
          capture_stdout { described_class.start([], destination_root: @destination_root) }
        end.to raise_error(SystemExit) { |error| expect(error.status).to eq(1) }

        expect(reloaded(credentials).read).to eq(content)
      ensure
        $stderr = original_stderr
      end
    end

    it "末尾改行の無い通常の値は保って鍵を足す" do
      credentials = write_credentials(build_credentials(@destination_root), "a: 1")

      run_generator(credentials)

      expect(reloaded(credentials).config[:a]).to eq(1)
      expect(reloaded(credentials).config[:pqc_record_key]).to be_a(String)
    end

    it "認証鍵の無い0.3.0形式の鍵は残し、入れ替えを案内する" do
      legacy = PqcRails::HybridKem.open(:ml_kem_768, &:generate_keypair)
      encoded = PqcRails::KeySource.encode(PqcRails::HybridKem::Keypair.new(legacy.public_key, legacy.secret_key))
      credentials = write_credentials(build_credentials(@destination_root), { "pqc_session_key" => encoded }.to_yaml)
      allow(Rails).to receive(:application).and_return(double("Rails.application", credentials: credentials))

      output, status = run_capturing(credentials)

      expect(output).to include("pqc_session_key was generated by pqc_rails 0.3.0")
      expect(status).to be_nil
      expect(reloaded(credentials).config[:pqc_session_key]).to eq(encoded)
    end

    it "認証鍵を持つ今の形式の鍵は、警告せず設定済みとして扱う" do
      current = PqcRails::KeySource.encode(PqcRails::HybridKem.open(:ml_kem_768, &:generate_keypair))
      credentials = write_credentials(build_credentials(@destination_root),
                                      { "pqc_session_key" => current, "pqc_record_key" => current }.to_yaml)
      allow(Rails).to receive(:application).and_return(double("Rails.application", credentials: credentials))

      output = capture_stdout { described_class.start([], destination_root: @destination_root) }

      expect(output).to include("pqc_session_key is already set", "pqc_record_key is already set")
      expect(output).not_to include("0.3.0", "not a valid")
      expect(output).not_to include(current)
    end

    it "不正な鍵は残し、値を出力しない" do
      credentials = write_credentials(build_credentials(@destination_root), "pqc_record_key: not-a-valid-secret\n")

      output, status = run_capturing(credentials)

      expect(status).to eq(1)

      expect(output).to include("pqc_record_key is not a valid pqc_rails key")
      expect(output).to include("do not move it to the previous keys")
      expect(output).not_to include("not-a-valid-secret")
      expect(reloaded(credentials).config[:pqc_record_key]).to eq("not-a-valid-secret")
    end

    it "シードだけの鍵は残し、旧鍵へ移さないよう案内する" do
      seed = Base64.strict_encode64("\x01".b * 32)
      credentials = write_credentials(build_credentials(@destination_root), "pqc_record_key: #{seed}\n")

      output, status = run_capturing(credentials)

      expect(status).to eq(1)

      expect(output).to include("pqc_record_key looks like a seed-only key")
      expect(output).to include("do not move it to the previous keys")
      expect(output).not_to include(seed)
      expect(reloaded(credentials).config[:pqc_record_key]).to eq(seed)
    end

    def capture_stdout
      original = $stdout
      $stdout = StringIO.new
      yield
      $stdout.string
    ensure
      $stdout = original
    end
    it "使えない鍵があっても、足りない鍵は書き足してから失敗で終了する" do
      credentials = write_credentials(build_credentials(@destination_root), "pqc_record_key: not-a-valid-secret\n")

      _output, status = run_capturing(credentials)

      expect(status).to eq(1)
      expect(PqcRails::KeySource.decode(reloaded(credentials).config[:pqc_session_key]).authentication_key).to be_a(String)
    end

    it "壊れた鍵が環境変数にある時も、失敗で終了する" do
      credentials = build_credentials(@destination_root)
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with("PQC_SESSION_KEY", nil).and_return("broken")

      output, status = run_capturing(credentials)

      expect(output).to include("pqc_session_key is not a valid pqc_rails key")
      expect(status).to eq(1)
    end
  end

  describe "旧鍵の確認" do
    def write_credentials(credentials, content)
      credentials.change { |tmp_path| tmp_path.write(content) }
      reloaded(credentials)
    end

    def legacy_key
      legacy = PqcRails::HybridKem.open(:ml_kem_768, &:generate_keypair)
      PqcRails::KeySource.encode(PqcRails::HybridKem::Keypair.new(legacy.public_key, legacy.secret_key))
    end

    it "今の形式と0.3.0形式の旧鍵は、知らせずに成功で終了する" do
      credentials = write_credentials(build_credentials(@destination_root),
                                      { "pqc_record_previous_keys" => [valid_key, legacy_key] }.to_yaml)

      output, status = run_capturing(credentials)

      expect(status).to be_nil
      expect(output).not_to include("pqc_record_previous_keys")
    end

    it "壊れた旧鍵を何世代目か知らせ、値を出さずに失敗で終了する" do
      credentials = write_credentials(build_credentials(@destination_root),
                                      { "pqc_session_previous_keys" => [valid_key, "broken-previous"] }.to_yaml)

      output, status = run_capturing(credentials)

      expect(output).to include("pqc_session_previous_keys #2 is not a valid pqc_rails key")
      expect(output).not_to include("broken-previous")
      expect(status).to eq(1)
    end

    it "シードだけの旧鍵を知らせ、失敗で終了する" do
      seed = Base64.strict_encode64("\x01".b * 32)
      credentials = write_credentials(build_credentials(@destination_root), { "pqc_record_previous_keys" => [seed] }.to_yaml)

      output, status = run_capturing(credentials)

      expect(output).to include("pqc_record_previous_keys #1 looks like a seed-only key")
      expect(output).not_to include(seed)
      expect(status).to eq(1)
    end

    it "環境変数のカンマ区切りの末尾の空の要素は、実行時と同じく無視して成功で終了する" do
      credentials = build_credentials(@destination_root)
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with("PQC_RECORD_PREVIOUS_KEYS", nil).and_return("#{valid_key},")

      _output, status = run_capturing(credentials)

      expect(status).to be_nil
    end

    it "環境変数のカンマ区切りの途中の空の世代を知らせ、失敗で終了する" do
      credentials = build_credentials(@destination_root)
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with("PQC_RECORD_PREVIOUS_KEYS", nil).and_return("#{valid_key},,#{valid_key}")

      output, status = run_capturing(credentials)

      expect(output).to include("pqc_record_previous_keys #2 is empty")
      expect(status).to eq(1)
    end

    it "空の環境変数は旧鍵なしとして扱い、成功で終了する" do
      credentials = build_credentials(@destination_root)
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with("PQC_SESSION_PREVIOUS_KEYS", nil).and_return("")

      _output, status = run_capturing(credentials)

      expect(status).to be_nil
    end
  end

  describe "鍵の書き込みで平文と鍵を残さない" do
    it "credentialsを一時ファイルを通さずに書く" do
      credentials = build_credentials(@destination_root)
      expect(credentials).not_to receive(:change)

      run_generator(credentials)

      expect(reloaded(credentials).config[:pqc_record_key]).to be_a(String)
    end

    it "生成した鍵を入れた文字列を、書いた後にゼロで埋める" do
      credentials = build_credentials(@destination_root)
      before_wipe = []
      passed = []
      allow(PqcRails::SecretBuffer).to receive(:wipe).and_wrap_original do |original, *strings|
        before_wipe.concat(strings.compact.map(&:dup))
        passed.concat(strings.compact)
        original.call(*strings)
      end

      run_generator(credentials)

      record_key = reloaded(credentials).config[:pqc_record_key]
      expect(before_wipe).to include(record_key)
      expect(before_wipe).to include(a_string_including("pqc_session_key: ", "pqc_record_key: #{record_key}"))
      key_holders = passed.select.with_index { |_, i| before_wipe[i].include?(record_key) }
      expect(key_holders).not_to be_empty
      expect(key_holders).to all(satisfy { |string| string.bytes.uniq == [0] })
    end

    it "生成した鍵の文字列そのものを、書いた後にゼロで埋める" do
      generated = []
      allow(PqcRails::KeySource).to receive(:encode).and_wrap_original do |original, keypair|
        original.call(keypair).tap { |key| generated << key }
      end

      run_generator(build_credentials(@destination_root))

      expect(generated.size).to eq(2)
      expect(generated).to all(satisfy { |string| string.bytes.uniq == [0] })
    end

    it "credentialsを読んだハッシュの鍵の値そのものを、確かめた後にゼロで埋める" do
      credentials = build_credentials(@destination_root)
      credentials.change do |tmp_path|
        tmp_path.write({ "pqc_session_key" => valid_key, "pqc_record_previous_keys" => [valid_key] }.to_yaml)
      end
      parsed = []
      reloaded_credentials = reloaded(credentials)
      allow(YAML).to receive(:safe_load).and_wrap_original do |original, *args, **options|
        original.call(*args, **options).tap { |hash| parsed << hash }
      end

      run_generator(reloaded_credentials)

      values = parsed.flat_map { |hash| hash.values.flat_map { |value| Array(value) } }
      expect(values.size).to be >= 4
      expect(values).to all(satisfy { |string| string.bytes.uniq == [0] })
    end
  end

  describe "手順書のURL" do
    it "入れた版のタグの手順書を指す" do
      expect(described_class::MIGRATION_URL)
        .to eq("https://github.com/mabutast/pqc_rails/blob/v#{PqcRails::VERSION}/docs/MIGRATION.md")
      expect(File).to exist(File.expand_path("../../docs/MIGRATION.md", __dir__))
    end
  end

  describe "再実行時のinitializer" do
    it "編集済みのinitializerを上書きしない" do
      credentials = build_credentials(@destination_root)
      run_generator(credentials)
      path = File.join(@destination_root, "config/initializers/pqc_rails.rb")
      File.write(path, "# edited\n")

      run_generator(reloaded(credentials))

      expect(File.read(path)).to eq("# edited\n")
    end
  end

  def valid_key
    PqcRails::KeySource.encode(PqcRails::HybridKem.open(:ml_kem_768, &:generate_keypair))
  end

  # 出力(標準出力と標準エラー)と、終了した時の終了コード(終了しなければnil)を返す。
  def run_capturing(credentials, args = [])
    allow(Rails).to receive(:application).and_return(double("Rails.application", credentials: credentials))
    original_stdout = $stdout
    original_stderr = $stderr
    $stdout = $stderr = StringIO.new
    status = nil
    begin
      described_class.start(args, destination_root: @destination_root)
    rescue SystemExit => e
      status = e.status
    end
    [$stdout.string, status]
  ensure
    $stdout = original_stdout
    $stderr = original_stderr
  end

  def reloaded(credentials)
    ActiveSupport::EncryptedConfiguration.new(
      config_path: credentials.content_path.to_s,
      key_path: credentials.key_path.to_s,
      env_key: "RAILS_MASTER_KEY",
      raise_if_missing_key: true
    )
  end
end
