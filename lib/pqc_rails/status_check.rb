# frozen_string_literal: true

require_relative "key_source"
require_relative "session/key_manager"
require_relative "active_record/key_provider"

module PqcRails
  # `rails pqc_rails:status` から呼ばれる、実行時の設定状況の自己診断。
  #
  # 鍵未設定(MissingKeyError)はセッション/DBの暗号化・復号が実際に走るまで発覚しない
  # 遅延的なエラーのため、デプロイ前・導入直後に能動的に確認できる手段として用意する。
  # liboqs自体の読み込みはgem require時(FFI::Library#ffi_lib)に即座に失敗するため、
  # このチェックが実行できている時点で既に成功している。ここでは参考情報として
  # 実際に使われているパスのみ報告する。
  class StatusCheck
    Result = Struct.new(:name, :ok, :detail, keyword_init: true)
    SEED_ONLY_DETAIL = "シードだけの秘密鍵の形式のようです。pqc_railsの鍵(公開鍵・秘密鍵・認証鍵をまとめた値)を、" \
                       "`rails generate pqc_rails:install` で生成して設定してください"

    def self.run
      new.run
    end

    def run
      [
        liboqs_result,
        key_result(name: "セッション鍵 (PQC_SESSION_KEY)",
                   env_var: Session::KeyManager::ENV_VAR, credentials_key: Session::KeyManager::CREDENTIALS_KEY),
        previous_keys_result(name: "セッション旧鍵 (PQC_SESSION_PREVIOUS_KEYS)",
                              env_var: Session::KeyManager::PREVIOUS_ENV_VAR,
                              credentials_key: Session::KeyManager::PREVIOUS_CREDENTIALS_KEY),
        key_result(name: "DBレコード鍵 (PQC_RECORD_KEY)",
                   env_var: ActiveRecord::KeyProvider::ENV_VAR, credentials_key: ActiveRecord::KeyProvider::CREDENTIALS_KEY),
        previous_keys_result(name: "DBレコード旧鍵 (PQC_RECORD_PREVIOUS_KEYS)",
                              env_var: ActiveRecord::KeyProvider::PREVIOUS_ENV_VAR,
                              credentials_key: ActiveRecord::KeyProvider::PREVIOUS_CREDENTIALS_KEY),
        session_store_result,
        legacy_cookie_result,
        active_record_encryption_result,
        encrypted_attributes_result,
        column_capacity_result,
        algorithms_result
      ]
    end

    private

    def liboqs_result
      Result.new(name: "liboqs", ok: true,
                 detail: "#{PqcRails.configuration.liboqs_path} を使用中(版 #{PqcRails.liboqs_version})")
    end

    def key_result(name:, env_var:, credentials_key:)
      encoded = KeySource.fetch(env_var: env_var, credentials_key: credentials_key)
      state = encoded && key_state(encoded)
      if state == :truncated
        Result.new(name: name, ok: false, detail: "鍵の値が途中で切れています。鍵の値を最後まで貼り直してください")
      elsif state == :seed_only
        Result.new(name: name, ok: false, detail: "鍵の値が#{SEED_ONLY_DETAIL}")
      elsif state == :legacy
        Result.new(name: name, ok: false,
                   detail: "認証鍵を持たない0.3.0以前の形式の鍵です。新しい鍵を生成してローテーションしてください(docs/MIGRATION.md)")
      elsif encoded
        Result.new(name: name, ok: true, detail: "設定済み")
      else
        Result.new(name: name, ok: false,
                   detail: "未設定です。`rails generate pqc_rails:install` を実行したか確認してください")
      end
    end

    # 途中で切れた鍵なら:truncated、シードだけの秘密鍵らしい値なら:seed_only、
    # 認証鍵を持たない(0.3.0以前に生成した)鍵なら:legacyを返す。
    # Base64として読めない等の値は、ここでは判定しない(nil)。
    def key_state(encoded)
      :legacy if KeySource.decode(encoded).authentication_key.nil?
    rescue KeySource::SeedOnlyKeyError
      :seed_only
    rescue PqcRails::Error
      :truncated
    rescue ArgumentError, TypeError, NoMethodError
      nil
    end

    def previous_keys_result(name:, env_var:, credentials_key:)
      raw = KeySource.fetch(env_var: env_var, credentials_key: credentials_key)
      entries = raw.nil? ? [] : (raw.is_a?(::Array) ? raw : raw.split(","))
      count = entries.size
      states = entries.map { |encoded| key_state(encoded.strip) }
      truncated = states.index(:truncated)
      seed_only = states.index(:seed_only)

      if truncated
        Result.new(name: name, ok: false,
                   detail: "#{truncated + 1}世代目の旧鍵の値が途中で切れています。鍵の値を最後まで貼り直してください")
      elsif seed_only
        Result.new(name: name, ok: false, detail: "#{seed_only + 1}世代目の旧鍵の値が#{SEED_ONLY_DETAIL}")
      elsif count.zero?
        Result.new(name: name, ok: true, detail: "未設定(ローテーション中ではありません)")
      else
        Result.new(name: name, ok: true, detail: "#{count}世代の旧鍵を保持中(鍵ローテーション中)")
      end
    end

    def session_store_result
      unless defined?(::Rails) && ::Rails.respond_to?(:application) && ::Rails.application
        return Result.new(name: "セッションストア", ok: false, detail: "Rails.applicationが初期化されていません")
      end

      if ::Rails.application.middleware.any? { |m| m.klass == PqcRails::Session::PqcCookieStore }
        Result.new(name: "セッションストア", ok: true, detail: ":pqc_cookie_store が有効です")
      else
        Result.new(name: "セッションストア", ok: false,
                   detail: "config.session_store :pqc_cookie_store が設定されていません")
      end
    rescue StandardError => e
      Result.new(name: "セッションストア", ok: false, detail: "確認できませんでした(#{e.message})")
    end

    # 旧形式のCookieは公開鍵だけで作れるので、読み続けている状態に気付けるようにする。
    def legacy_cookie_result
      name = "旧形式のCookie"
      config = PqcRails.configuration
      deadline = config.accept_legacy_cookies_until
      if config.ciphertext_format == :v0
        Result.new(name: name, ok: false, detail: legacy_format_detail)
      elsif deadline.nil?
        Result.new(name: name, ok: true, detail: "読みません")
      elsif Time.now > deadline
        Result.new(name: name, ok: true, detail: "期限を過ぎたので読みません。accept_legacy_cookies_untilは削除できます")
      elsif (error = attribute_key_check_error)
        Result.new(name: name, ok: false,
                   detail: "属性ごとのkey_providerの鍵を確かめられないので、期限内でも旧形式のCookieは読みません(#{error.class})")
      elsif legacy_session_key_shared?
        Result.new(name: name, ok: false,
                   detail: "セッションとDBに同じ鍵を設定しているので、期限内でも旧形式のCookieは読みません。既存のセッションは切れます")
      else
        Result.new(name: name, ok: true,
                   detail: "#{deadline.getutc.strftime('%Y-%m-%d %H:%M')} UTCまで、0.3.0以前の鍵宛のCookieを読みます")
      end
    end

    def legacy_format_detail
      problems = []
      problems << "今のセッション鍵では旧形式のCookieを書けず、セッションの保存がエラーになります" if session_key_blocks_legacy?
      problems << "今のDBレコード鍵では旧形式の値を書けず、暗号化属性の保存がエラーになります" if record_key_blocks_legacy?
      return "ciphertext_formatが:v0ですが、#{problems.join('。')}。docs/MIGRATION.mdの手順で鍵か設定を直してください" if problems.any?

      "ciphertext_formatが:v0なので、0.3.0以前の鍵宛の旧形式のCookieを読みます。全台の更新後に設定を削除してください"
    end

    def session_key_blocks_legacy?
      !Session::Encryptor.new(session_store_options[:keypair] || Session::KeyManager.keypair).legacy_write_blocker.nil?
    rescue PqcRails::Error, ArgumentError, TypeError
      false
    end

    def record_key_blocks_legacy?
      [ActiveRecord::KeyProvider.new, *ActiveRecord::KeyProvider.configured].any? do |provider|
        record_key_has_authentication_key?(provider)
      end
    end

    def record_key_has_authentication_key?(provider)
      !provider.encryption_key.secret.authentication_key.nil?
    rescue PqcRails::Error, ArgumentError, TypeError
      false
    end

    # 属性ごとのkey_providerの公開鍵を読めない時の例外。読めればnil。
    # 先にモデルを読み込む。モデルの読み込みの失敗(NameError・LoadError・SyntaxError等)もここで受け、statusを止めない。
    # 実行時の比べ方(Encryptorの#attribute_record_public_keys)と同じく、公開鍵をバイト列に直すところまで通す。
    # 例外のメッセージは接続情報を含みうるので、呼び出し側はクラス名だけを出す。
    def attribute_key_check_error
      eager_load_models
      ActiveRecord::KeyProvider.per_attribute.flat_map(&:public_keys).map(&:b)
      nil
    rescue StandardError, ScriptError => e
      e
    end

    # 旧形式のCookieを読むはずの鍵(認証鍵を持たないセッション鍵)が、DBの鍵と同じかどうか。
    # 属性ごとのkey_providerも比べる(モデルはattribute_key_check_errorで読み込み済み)。
    # 現行のセッション鍵が未設定でも、旧鍵の世代は比べる(未設定のまま旧鍵だけで旧形式のCookieを読みうるため)。
    # :pqc_cookie_storeに鍵を直接渡していれば、PqcCookieStoreと同じくその鍵を使う。
    def legacy_session_key_shared?
      options = session_store_options
      keypairs = [options[:keypair] || current_session_keypair,
                  *(options[:previous_keypairs] || Session::KeyManager.previous_keypairs)].compact
      keypairs.any? { |keypair| keypair.authentication_key.nil? && Session::Encryptor.new(keypair).legacy_write_blocker }
    rescue PqcRails::Error, ArgumentError, TypeError
      false
    end

    def current_session_keypair
      Session::KeyManager.keypair
    rescue PqcRails::MissingKeyError
      nil
    end

    def active_record_encryption_result
      return Result.new(name: "ActiveRecord::Encryption", ok: false, detail: "activerecordが読み込まれていません") unless defined?(::ActiveRecord::Encryption)

      if ::ActiveRecord::Encryption.context.cipher.is_a?(PqcRails::Cipher)
        Result.new(name: "ActiveRecord::Encryption", ok: true, detail: "PqcRails::Cipher が設定されています")
      else
        Result.new(name: "ActiveRecord::Encryption", ok: false,
                   detail: "PqcRails::ActiveRecord::Context.install! が呼ばれていません")
      end
    rescue StandardError => e
      Result.new(name: "ActiveRecord::Encryption", ok: false, detail: "確認できませんでした(#{e.message})")
    end

    # encryptsで暗号化している属性の一覧。件数・暗号文の内訳は数えない(pqc_rails Proのpqc_rails:pro:inventory)。
    # 一覧を作る前にモデルを読み込む(eager_load_models)。
    def encrypted_attributes_result
      name = "暗号化している属性"
      return Result.new(name: name, ok: true, detail: "activerecordが読み込まれていません") unless defined?(::ActiveRecord::Base)

      eager_load_models
      listed = encrypted_models.map { |model| "#{model.name}(#{model.encrypted_attributes.map(&:to_s).sort.join(', ')})" }
      if listed.empty?
        Result.new(name: name, ok: true,
                   detail: "見つかりません。encrypts を書いたモデルが読み込まれているか確認してください")
      else
        Result.new(name: name, ok: true, detail: listed.join(", "))
      end
    rescue StandardError, ScriptError => e
      Result.new(name: name, ok: false, detail: "確認できませんでした(#{e.message})")
    end

    def encrypted_models
      ActiveRecord::KeyProvider.encrypted_models.reject { |model| model.name.nil? }.sort_by(&:name)
    end

    # rakeタスクの:environmentはモデルを読み込まないので、モデルを見る前に読み込む。
    def eager_load_models
      app = rails_application
      app.eager_load! if app.respond_to?(:eager_load!)
    end

    # 例外のメッセージは接続情報を含みうるので、クラス名だけを出す。
    def column_capacity_result
      name = "暗号文が入る列"
      unless defined?(::ActiveRecord::Encryption) && ::ActiveRecord::Encryption.context.cipher.is_a?(PqcRails::Cipher)
        return Result.new(name: name, ok: true, detail: "PqcRails::Cipherを使っていないので確かめていません")
      end

      short = encrypted_models.flat_map do |model|
        ActiveRecord::ColumnCapacity.too_short(model).map do |column|
          "#{model.name}##{column.attribute}(列の上限#{column.limit}、暗号文は#{column.required}以上)"
        end
      end
      if short.empty?
        bounded = encrypted_models.flat_map do |model|
          ActiveRecord::ColumnCapacity.may_overflow(model).map { |column| "#{model.name}##{column.attribute}(列の上限#{column.limit})" }
        end
        return Result.new(name: name, ok: true, detail: "短い値の暗号文はすべての列に入ります") if bounded.empty?

        return Result.new(name: name, ok: true,
                          detail: "短い値の暗号文は入りますが、#{bounded.join(', ')}は長い値で上限を超えることがあります。text列を勧めます(docs/MIGRATION.md)")
      end

      Result.new(name: name, ok: false,
                 detail: "#{short.join(', ')}。text列に変更してください(docs/MIGRATION.md)")
    rescue ::ActiveRecord::ConnectionNotEstablished, ::ActiveRecord::NoDatabaseError, ::ActiveRecord::AdapterNotSpecified => e
      Result.new(name: name, ok: true,
                 detail: "DBに接続できないので確かめていません(#{e.class})。DBに接続できる環境で、もう一度実行してください")
    rescue StandardError => e
      Result.new(name: name, ok: false, detail: "確認できませんでした(#{e.class})")
    end

    # DBとセッションが新しく暗号化する時に暗号文へ書くアルゴリズムID。
    def algorithms_result
      Result.new(name: "使うアルゴリズム", ok: true,
                 detail: "DB: #{record_algorithm_id}、セッション: #{session_algorithm_id}")
    end

    def record_algorithm_id
      cipher = defined?(::ActiveRecord::Encryption) && ::ActiveRecord::Encryption.context.cipher
      cipher.is_a?(PqcRails::Cipher) ? cipher.algorithm_id : "pqc_railsを使っていません"
    rescue StandardError
      "確認できませんでした"
    end

    def session_algorithm_id
      return "pqc_railsを使っていません" unless cookie_store_item

      CiphertextFormat.algorithm_id(session_store_options[:pq_alg_name] || Session::Encryptor::DEFAULT_PQ_ALG_NAME)
    rescue StandardError
      "確認できませんでした"
    end

    def cookie_store_item
      rails_application&.middleware&.find { |m| m.klass == PqcRails::Session::PqcCookieStore }
    end

    # :pqc_cookie_storeに渡した設定(keypair・previous_keypairs・pq_alg_name)。使っていなければ空のハッシュ。
    def session_store_options
      item = cookie_store_item
      (item.respond_to?(:args) && item.args.grep(::Hash).last) || {}
    rescue StandardError
      {}
    end

    def rails_application
      ::Rails.application if defined?(::Rails) && ::Rails.respond_to?(:application)
    end
  end
end
