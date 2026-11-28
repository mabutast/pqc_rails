# frozen_string_literal: true

RSpec.describe PqcRails::ActiveRecord::KeyProvider do
  let(:keypair) { PqcRails::HybridKem.open(:ml_kem_512) { |hybrid| hybrid.generate_keypair } }

  around do |example|
    original = ENV.fetch(described_class::ENV_VAR, nil)
    original_previous = ENV.fetch(described_class::PREVIOUS_ENV_VAR, nil)
    example.run
  ensure
    ENV[described_class::ENV_VAR] = original
    ENV[described_class::PREVIOUS_ENV_VAR] = original_previous
  end

  describe "#encryption_key" do
    it "ActiveRecord::Encryption::KeyProvider互換(secret/public_tagsを持つ)のキーを返す" do
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(keypair)

      key = described_class.new.encryption_key

      expect(key.secret.public_key).to eq(keypair.public_key)
      expect(key.secret.secret_key).to eq(keypair.secret_key)
      expect(key.public_tags).to eq({})
    end

    it "環境変数が無い場合はRails.application.credentialsから読む" do
      ENV.delete(described_class::ENV_VAR)
      fake_app = double("Rails.application",
                         credentials: { described_class::CREDENTIALS_KEY => PqcRails::KeySource.encode(keypair) })
      allow(Rails).to receive(:application).and_return(fake_app)

      key = described_class.new.encryption_key

      expect(key.secret.public_key).to eq(keypair.public_key)
    end

    it "どちらにも鍵が無い場合はMissingKeyErrorを送出する" do
      ENV.delete(described_class::ENV_VAR)
      allow(Rails).to receive(:application).and_return(nil)

      expect { described_class.new.encryption_key }.to raise_error(PqcRails::MissingKeyError, /PQC_RECORD_KEY/)
    end

    it "store_key_referencesが有効な場合、public_tagsに鍵参照(encrypted_data_key_id)が設定される" do
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(keypair)
      allow(::ActiveRecord::Encryption.config).to receive(:store_key_references).and_return(true)

      key = described_class.new.encryption_key

      expect(key.public_tags.encrypted_data_key_id).to be_a(String)
    end
  end

  describe "#decryption_keys" do
    it "旧鍵が設定されていない場合は現行鍵のみを配列で返す" do
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(keypair)
      ENV.delete(described_class::PREVIOUS_ENV_VAR)
      provider = described_class.new

      keys = provider.decryption_keys(double("message"))

      expect(keys).to eq([provider.encryption_key])
    end

    it "旧鍵が設定されている場合は現行鍵に続けて旧鍵世代を返す(鍵ローテーション対応)" do
      previous_keypair = PqcRails::HybridKem.open(:ml_kem_512) { |hybrid| hybrid.generate_keypair }
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(keypair)
      ENV[described_class::PREVIOUS_ENV_VAR] = PqcRails::KeySource.encode(previous_keypair)
      provider = described_class.new

      keys = provider.decryption_keys(double("message"))

      expect(keys.size).to eq(2)
      expect(keys[0].secret.public_key).to eq(keypair.public_key)
      expect(keys[1].secret.public_key).to eq(previous_keypair.public_key)
    end
  end

  describe "鍵の取得元" do
    let(:other) { PqcRails::HybridKem.open(:ml_kem_512) { |hybrid| hybrid.generate_keypair } }

    def keypairs(count)
      Array.new(count) { PqcRails::HybridKem.open(:ml_kem_512, &:generate_keypair) }
    end

    def use_credentials(values)
      allow(Rails).to receive(:application).and_return(double("Rails.application", credentials: values))
    end

    it "現行鍵は、credentialsにも鍵があっても環境変数の鍵を使う" do
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(keypair)
      use_credentials(described_class::CREDENTIALS_KEY => PqcRails::KeySource.encode(other))

      expect(described_class.new.encryption_key.secret.public_key).to eq(keypair.public_key)
    end

    it "環境変数のカンマ区切りの旧鍵を、書いた順にすべて現行鍵の後に並べる" do
      previous = keypairs(3)
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(keypair)
      ENV[described_class::PREVIOUS_ENV_VAR] = previous.map { |each| PqcRails::KeySource.encode(each) }.join(",")

      keys = described_class.new.decryption_keys(double("message"))

      expect(keys.map { |key| key.secret.public_key }).to eq([keypair, *previous].map(&:public_key))
    end

    it "credentialsの配列の旧鍵を、書いた順にすべて現行鍵の後に並べる" do
      previous = keypairs(2)
      ENV.delete(described_class::ENV_VAR)
      ENV.delete(described_class::PREVIOUS_ENV_VAR)
      use_credentials(described_class::CREDENTIALS_KEY => PqcRails::KeySource.encode(keypair),
                      described_class::PREVIOUS_CREDENTIALS_KEY => previous.map { |each| PqcRails::KeySource.encode(each) })

      keys = described_class.new.decryption_keys(double("message"))

      expect(keys.map { |key| key.secret.public_key }).to eq([keypair, *previous].map(&:public_key))
    end

    it "旧鍵は、credentialsにも旧鍵があっても環境変数の旧鍵だけを使う" do
      env_previous, credentials_previous = keypairs(2)
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(keypair)
      ENV[described_class::PREVIOUS_ENV_VAR] = PqcRails::KeySource.encode(env_previous)
      use_credentials(described_class::PREVIOUS_CREDENTIALS_KEY => [PqcRails::KeySource.encode(credentials_previous)])

      keys = described_class.new.decryption_keys(double("message"))

      expect(keys.map { |key| key.secret.public_key }).to eq([keypair.public_key, env_previous.public_key])
    end

    it "鍵が無くても作る時はエラーにせず、暗号化と復号の鍵を求めた時にMissingKeyErrorを送出する" do
      ENV.delete(described_class::ENV_VAR)
      allow(Rails).to receive(:application).and_return(nil)

      provider = described_class.new

      expect { provider.encryption_key }.to raise_error(PqcRails::MissingKeyError)
      expect { provider.decryption_keys(double("message")) }.to raise_error(PqcRails::MissingKeyError)
    end

    it "渡した鍵ソースの鍵だけを使い、環境変数とcredentialsの鍵は使わない" do
      previous = keypairs(1).first
      ENV[described_class::ENV_VAR] = PqcRails::KeySource.encode(other)
      source = Struct.new(:current_keypair, :previous_keypairs).new(keypair, [previous])

      provider = described_class.new(key_source: source)

      expect(provider.encryption_key.secret.public_key).to eq(keypair.public_key)
      expect(provider.decryption_keys(double("message")).map { |key| key.secret.public_key })
        .to eq([keypair.public_key, previous.public_key])
    end
  end

  describe "#public_keys" do
    it "現行鍵と旧鍵の公開鍵だけを返す" do
      previous = PqcRails::HybridKem.open(:ml_kem_512, &:generate_keypair)
      source = Struct.new(:current_keypair, :previous_keypairs).new(keypair, [previous])

      expect(described_class.new(key_source: source).public_keys).to eq([keypair.public_key, previous.public_key])
    end

    it "現行鍵が無ければ、旧鍵の公開鍵だけを返す" do
      previous = PqcRails::HybridKem.open(:ml_kem_512, &:generate_keypair)
      source = Object.new
      source.define_singleton_method(:current_keypair) { raise PqcRails::MissingKeyError, "missing" }
      source.define_singleton_method(:previous_keypairs) { [previous] }

      expect(described_class.new(key_source: source).public_keys).to eq([previous.public_key])
    end
  end

  describe "Key" do
    it "鍵IDは暗号文に書く鍵ID(CiphertextFormat.key_id)と同じ値になる" do
      key = described_class::Key.new(keypair)

      expect(key.id).to eq(PqcRails::CiphertextFormat.key_id(keypair.public_key))
    end

    it "public_tagsは同じオブジェクトを返し、書いた値が残る" do
      key = described_class::Key.new(keypair)
      key.public_tags.encrypted_data_key_id = "abcd"

      expect(key.public_tags.encrypted_data_key_id).to eq("abcd")
    end
  end

  describe ".configured" do
    let(:installed) { described_class.new(key_source: Struct.new(:current_keypair, :previous_keypairs).new(keypair, [])) }

    around do |example|
      original = described_class.installed
      described_class.installed = installed
      example.run
    ensure
      described_class.installed = original
    end

    it "今のコンテキストのkey_providerがRails標準のもの(公開鍵を返さない)なら含めない" do
      rails_provider = ::ActiveRecord::Encryption::KeyProvider.new(::ActiveRecord::Encryption::Key.new("a" * 32))
      allow(::ActiveRecord::Encryption).to receive(:context).and_return(double("context", key_provider: rails_provider))

      expect(described_class.configured).to eq([installed])
    end

    it "今のコンテキストのkey_providerを読むと設定のエラーになる時は、install!のものだけを返す" do
      context = double("context")
      allow(context).to receive(:key_provider).and_raise(::ActiveRecord::Encryption::Errors::Configuration, "missing key")
      allow(::ActiveRecord::Encryption).to receive(:context).and_return(context)

      expect(described_class.configured).to eq([installed])
    end

    it "ActiveRecord::Encryptionが読み込まれていなければ、install!のものだけを返す" do
      hide_const("ActiveRecord::Encryption")

      expect(described_class.configured).to eq([installed])
    end
  end

  describe "Marshal" do
    it "独自の鍵ソースは、覚えた鍵を含めずに鍵ソースのまま書き、読み戻すとその鍵ソースから鍵を読む" do
      stub_const("SpecMarshalKeys", { "main" => keypair })
      source_class = Class.new do
        def initialize(name) = @name = name
        def current_keypair = SpecMarshalKeys.fetch(@name)
        def previous_keypairs = []
      end
      stub_const("SpecMarshalSource", source_class)
      provider = described_class.new(key_source: SpecMarshalSource.new("main"))
      provider.encryption_key

      dumped = Marshal.dump(provider)
      loaded = Marshal.load(dumped)

      expect(dumped).not_to include(keypair.secret_key)
      expect(dumped).to include("SpecMarshalSource")
      expect(loaded.encryption_key.secret.public_key).to eq(keypair.public_key)
    end
  end

  describe ".encrypted_models" do
    before { @models_before = ::ActiveRecord::Base.descendants }

    # 例ごとに作ったモデルを、後の例の一覧に残さない。
    after { (::ActiveRecord::Base.descendants - @models_before).each { |model| model.abstract_class = true } }

    it "encryptsを書いたモデルだけを返し、暗号化属性の無いモデルと抽象クラスは返さない" do
      encrypted = Class.new(::ActiveRecord::Base) { encrypts :secret }
      plain = Class.new(::ActiveRecord::Base)
      abstract = Class.new(::ActiveRecord::Base) do
        self.abstract_class = true
        encrypts :secret
      end

      models = described_class.encrypted_models

      expect(models).to include(encrypted)
      expect(models).not_to include(plain, abstract)
    end
  end

  describe ".encrypted_models(ActiveRecordが無い時)" do
    it "ActiveRecord::Baseが読み込まれていなければ、空の一覧を返す" do
      hide_const("ActiveRecord::Base")

      expect(described_class.encrypted_models).to eq([])
    end
  end
end
