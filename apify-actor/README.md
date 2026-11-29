# Deterministic AI Agent Verifier & Exact Math Oracle (Apify Store / MCP + Pay-Per-Event)

AIエージェント（`mcp.apify.com`・x402・自動化パイプライン）向けの **LLMフリー・決定論的検証＆厳密計算 Actor** です。

## 提供する5つの決定論的オペレーション

1. `validate_schema` — JSON Schema（Draft 4/7/2019-09/2020-12）厳密検証＋LLM自己修正ヒント＋SHA-256ダイジェスト
2. `validate_cron` — 5フィールド UTC Cron 厳密パーサー＆次回実行時刻計算（閏年対応）
3. `validate_ledger` — 浮動小数点誤差ゼロ（`BigInt`）複式仕訳バランス検証
4. `allocate_proportional` — 端数ズレゼロの最大剰余法（Hamilton法）按分計算
5. `attest_artifact` — 成果物検証＋IC Mainnet オンチェーン改ざん不能証跡アンカリング

## Apify Store への出品手順（約3分・無料）

1. [Apify Console](https://console.apify.com/) で無料アカウントを作成（Googleログイン可）。
2. ローカルの `apify-actor` フォルダから Apify CLI でプッシュ（または GitHub 連携）：
   ```powershell
   cd C:\Users\vaio-\.gemini\antigravity\scratch\machine-utility-foundry\apify-actor
   npx.cmd apify-cli login
   npx.cmd apify-cli push
   ```
3. Apify Console の対象 Actor → **Settings → Environment variables** に以下を設定（`attest_artifact` を使う場合のみ）：
   - `ICP_ORACLE_BASE_URL` = `https://gch3j-siaaa-aaaae-ahhnq-cai.raw.icp0.io`
   - `ICP_ORACLE_SHARED_SECRET` = （Caffeine Admin で設定した合言葉・Secret チェックをON）
4. **Monetization タブ** で **Pay per event (PPE)** を選択し、以下の2イベントを登録：
   - `verification-run` → `$0.005`
   - `onchain-attestation` → `$0.02`
5. **Publication タブ** で **Public（Apify Store + MCP 公開）** に切り替えて完了。
   - 公開後、世界中の AI エージェントが `mcp.apify.com` および Apify x402 レール経由で自動発見・自動課金できるようになります。
