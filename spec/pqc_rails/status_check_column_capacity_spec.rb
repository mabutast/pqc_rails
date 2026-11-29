# frozen_string_literal: true

require "tmpdir"
require_relative "../support/test_database"

RSpec.describe PqcRails::StatusCheck, "暗号文が入る列" do
  let(:keypair) { PqcRails::HybridKem.open(:ml_kem_512) { |hybrid| hybrid.generate_keypair } }
  let(:model) do
    Class.new(::ActiveRecord::Base) do
      self.table_name = "status_capacity_rows"
      encrypts :secret
    end
  end
  let(:check) { described_class.new }

  before(:all) do
    TestDatabase.connect
    ::ActiveRecord::Migration.verbose = false
    ::ActiveRecord::Schema.define do
      create_table(:status_capacity_rows, force: true) { |t| t.string :secret, limit: 64 }
    end
  end

  around do |example|
    original = ENV.fetch("PQC_RECORD_KEY", nil)
    ENV["PQC_RECORD_KEY"] = PqcRails::KeySource.encode(keypair)
    PqcRails::ActiveRecord::Context.install!(pq_alg_name: :ml_kem_512)
    example.run
  ensure
    ENV["PQC_RECORD_KEY"] = original
  end

  # 名前は例の中だけで付ける。名前の残ったクラスは、ほかのspecの属性の一覧に現れるため。
  before do
    allow(model).to receive(:name).and_return("StatusCapacityRow")
    allow(check).to receive(:encrypted_models).and_return([model])
  end

  def result = check.send(:column_capacity_result)

  it "暗号文が入らない列をモデル名・属性名・長さで報告し、失敗にする" do
    expect(result.ok).to be false
    expect(result.detail).to include("StatusCapacityRow#secret", "列の上限64", "text列")
  end

  it "すべての列に入る場合は成功にする" do
    allow(PqcRails::ActiveRecord::ColumnCapacity).to receive(:too_short).and_return([])

    expect(result.ok).to be true
  end

  it "確かめられない場合は失敗にし、例外のメッセージを出さない" do
    allow(PqcRails::ActiveRecord::ColumnCapacity).to receive(:too_short).and_raise(StandardError, "password=hunter2") # pragma: allowlist secret

    expect(result.ok).to be false
    expect(result.detail).to include("StandardError")
    expect(result.detail).not_to include("hunter2")
  end

  [::ActiveRecord::ConnectionNotEstablished, ::ActiveRecord::NoDatabaseError, ::ActiveRecord::AdapterNotSpecified].each do |error|
    it "DBに接続できない場合(#{error})は失敗にせず、確かめていないことを例外のクラス名と一緒に報告する" do
      allow(PqcRails::ActiveRecord::ColumnCapacity).to receive(:too_short).and_raise(error, "host=db.internal")

      expect(result.ok).to be true
      expect(result.detail).to include("確かめていません", error.name, "もう一度")
      expect(result.detail).not_to include("db.internal")
    end
  end

  context "本当にDBに接続できない場合" do
    # リンク先の無いシンボリックリンクの下はディレクトリを作れないので、SQLiteを開けない(無いディレクトリならアダプタが作ってしまう)。
    # Rails 7.1 は親ディレクトリが無い時(ENOENT)だけ、Rails 8.1 はディレクトリを作れない時すべてを NoDatabaseError にする。
    # この形はどちらにも当たる。ファイルの下のパスは、Rails 7.1 では Errno::EEXIST がそのまま出る。
    # テスト全体の接続は変えず、このクラスだけを繋ぐ。
    let(:dir) { Dir.mktmpdir.tap { |path| File.symlink(File.join(path, "missing", "target"), File.join(path, "link")) } }
    let(:unreachable_base) do
      stub_const("StatusUnreachableBase", Class.new(::ActiveRecord::Base) { self.abstract_class = true }).tap do |base|
        base.establish_connection(adapter: "sqlite3", database: File.join(dir, "link", "sub", "db.sqlite3"))
      end
    end
    let(:model) do
      Class.new(unreachable_base) do
        self.table_name = "status_capacity_rows"
        encrypts :secret
      end
    end

    after do
      unreachable_base.remove_connection
      FileUtils.remove_entry(dir)
    end

    it "失敗にせず、確かめていないと報告する" do
      expect(result.ok).to be true
      expect(result.detail).to include("確かめていません")
    end
  end

  it "PqcRails::Cipherを使っていない場合は確かめない" do
    allow(::ActiveRecord::Encryption.context).to receive(:cipher).and_return(::ActiveRecord::Encryption::Cipher.new)

    expect(result.ok).to be true
    expect(result.detail).to include("確かめていません")
  end
end
