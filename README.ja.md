[English](README.md) | **日本語**

> [!WARNING]
> **これは [NVIDIA/NOCA](https://github.com/NVIDIA/NOCA) の非公式なWindows版です。NVIDIAが製作、サポート、公認しているものではありません。**
>
> **テストしたのはWindows版のビルドだけです。** 1台のWindows 11 Proで、1種類のモデルを使い、短い作業を試しました。LinuxとmacOSのコードは残っていますが、この移植版ではテストしていません。LinuxとmacOSでは本家版を使ってください。長時間の動作もテストしていません。
>
> 使う前に、次の点を確認してください。
>
> - **ネットワークの隔離がLinux版より弱くなっています。** サンドボックスから、同じPCで動いているほかのサービスに接続できることがあります。詳しくは[サンドボックスの制限](docs/windows.md#limits-of-the-sandbox)(英語)を参照してください。
> - **診断データがMicrosoftに送られます。** サンドボックスを動かすMXCが送るもので、止める設定はありません。詳しくは[診断データ](docs/windows.md#diagnostic-data-sent-to-microsoft)(英語)を参照してください。
> - **エージェントは実際の権限で動きます。** 自分のPCを操作対象にすると、コマンドは自分の権限で実行され、スクリーンショットは設定したモデルに送られます。できるだけ、別のPCか仮想マシンを使ってください。
> - **配布パッケージはまだありません。** [自分でビルドする](docs/windows.md#build-a-package)(英語)必要があります。
> - **この注意書きより下は、NVIDIAが書いた本家版READMEの日本語訳です。** ベンチマーク結果は、この移植版で測ったものではありません。
>
> 導入手順と本家版との違いは、[NOCA on Windows](docs/windows.md)(英語)にまとめています。

この日本語版は参考訳です。英語版と内容が異なる場合は、[英語版](README.md)が優先します。リンク先の文書は、ほとんどが英語です。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/noca-dark.svg">
    <img src="docs/readme/noca-light.svg" width="820" alt="NVIDIA-Labs Open Computer Agent (NOCA)">
  </picture>
</p>

<h3 align="center">1つのターミナルから、複数のデスクトップでAIエージェントを動かす。</h3>

<p align="center">
  <a href="https://github.com/NVIDIA"><img src="docs/readme/nvidia.svg" alt="NVIDIA"></a>
  <a href="https://arxiv.org/abs/2612.29645"><img src="docs/readme/arxiv.svg" alt="arXiv 2612.29645"></a>
  <a href="https://arxiv.org/pdf/2612.29645"><img src="docs/readme/paper.svg" alt="NOCAの論文(PDF)"></a>
  <a href="https://research.nvidia.com/ai-security/five-controls-help-keep-computer-use-agents-within-scope"><img src="docs/readme/blog.svg" alt="NVIDIAのブログ"></a>
  <a href="LICENSE"><img src="docs/readme/license.svg" alt="ライセンス: Apache 2.0"></a>
</p>

<p align="center">
  <strong>
  <a href="https://nvidia-noca.docs.buildwithfern.com/noca/docs/overview">ドキュメント</a> &nbsp;·&nbsp;
  <a href="https://nvidia-noca.docs.buildwithfern.com/noca/docs/quickstart">クイックスタート</a> &nbsp;·&nbsp;
  <a href="docs/cli/README.md">CLIリファレンス</a> &nbsp;·&nbsp;
  <a href="examples/demos/README.md">実行例</a> &nbsp;·&nbsp;
  <a href="https://arxiv.org/abs/2612.29645">論文</a> &nbsp;·&nbsp;
  <a href="https://research.nvidia.com/ai-security/five-controls-help-keep-computer-use-agents-within-scope">ブログ</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">セキュリティ</a>
  </strong>
</p>

**NOCA** は、AIエージェントがデスクトップアプリ、ブラウザー、ターミナルを安全に操作する方法を研究するための、実験用ツールキットです。隔離した操作対象のマシンでタスクを実行し、計画と実行に使うモデルを変えながら、ツールの承認、記録された操作、結果を調べられます。

NOCAは、エージェントと、実験を設定、実行、調査するためのツールを提供します。エージェントが動くサンドボックスは [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) が提供し、ファイルシステムとネットワークへのアクセスを実行時に制御します。操作対象のマシンは、エージェントのサンドボックスとは別のものです。そのマシンのコントローラーが、対象ユーザーのセッションを通じて操作します。

https://github.com/user-attachments/assets/e2138b01-bcf1-4cb4-9120-080ea8edf0b7

<p align="center">
  <sub>8台のVM、8個のサンドボックス、8件のタスクを並列に動かす実験の例。1つのターミナルからスクリプトで実行しています。</sub>
</p>

まず[クイックスタート](hosted_docs/docs/quickstart/index.mdx)に沿ってNOCAを準備し、最初のタスクを実行して、回答と記録された操作を確認してください。そのあと、[繰り返し実行できる例](examples/demos/README.md)からタスクを選びます。

## 研究の対象

- **セキュリティ制御:** サンドボックスのポリシー、認証情報の分離、ツールの承認が、エージェントのアクセスと操作をどう制限するかを調べます。
- **計画と実行:** エージェントが自然言語の目標を、GUIアプリ、ブラウザー、シェルでの操作にどう変えるかを調べます。
- **モデルの構成:** 計画、実行、評価に使うモデルを比較します。
- **タスクの分析:** 記録された操作、途中の状態、結果から、エージェントの振る舞いと失敗例を調べます。

コード、導入ガイド、実行例は、実験と評価のためのものです。

## ベンチマーク結果

次の結果は、表のモデルを使ってNOCAを実行したものです。OSWorldでは、最初の割合が、完全に達成したタスクの割合です。括弧内は、部分点を含めた割合です。

| ベンチマーク | モデル | タスク数 | 指標 | 結果 |
| --- | --- | ---: | --- | ---: |
| OSWorld 1.0 | Claude Opus 5.5 | 360 | 完全達成(部分点込み) | **88.1% (90.8%)** |
| OSWorld 2.1 | Claude Opus 5.5 | 108 | 完全達成(部分点込み) | **44.4% (83.0%)** |
| WebArena-Verified | Claude Opus 5.5 | 812件中678件 | 合格率 | **76.4%** |
| MyPCBench | Claude Opus 4.8 | 184 | 完全達成のタスク | **63.6%** |
| MyPCBench | GPT-5.6-sol | 184 | 完全達成のタスク | **60.3%** |
| WeaveBench | Claude Opus 4.7 | 114 | 合格率(スコア0.80以上) | **42.1%** |

## このリポジトリの内容

| 構成要素 | 役割 | 最初に読む文書 |
| --- | --- | --- |
| **CLI**(Go) | VMとエージェントのサンドボックスを作成、管理し、モデルへのリクエストを中継し、タスクを開始、監視します。 | [CLIのドキュメント](docs/cli/README.md) |
| **エージェント**(Python) | 画面、ブラウザー、ターミナルのツールを使い、計画、ツールの実行、結果の評価を行う実験用エージェントです。[OpenShell](https://github.com/NVIDIA/OpenShell) のサンドボックス内で動きます。 | [`agent/`](agent/) と[エージェントのドキュメント](agent/docs/README.md) |
| **VMサービス** | 操作対象のマシンで動くHTTPSサービスです。エージェントは、これを通じて画面、ブラウザー、ターミナルを操作します。GitHubのリリースで配布され、CLIがインストールします。 | [VMの使い方](docs/cli/README.md#vm-usage) |
| **ドキュメントサイト** | 導入ガイド、アーキテクチャの説明、CLIリファレンスです。`hosted_docs/` からFernで生成します。 | [`hosted_docs/`](hosted_docs/README.md) |

## 仕組み

![NOCAのアーキテクチャ: 操作者がCLIを使い、CLIがOpenShellのサンドボックスを作ってエージェントを動かし、エージェントがHTTPSのツールサービスを通じて対象のVMを操作する](docs/architecture.svg)

1. 利用者、または自動化した処理がCLIのコマンドを実行します。CLIは操作対象のVM(Multipass、またはSSHで接続する自分のマシン)を準備し、画面、ブラウザー、ターミナルの各サービスを起動します。
2. CLIが、エージェントのイメージからOpenShellのサンドボックスを作り、VMと結び付けます。
3. サンドボックス内のエージェントが、HTTPSでVMのサービスを呼び出し、次に何をするかを、設定されたモデルのエンドポイントに問い合わせます。プロバイダーの認証情報はCLIのルーターが扱い、サンドボックスには渡しません。
4. タスクの状態と実行イベントは、あとで調べられるように保存されます。CLIから、ログの確認、入力リクエストへの応答、ツールの承認の確認、タスクの実行の制御ができます。

詳しくは、[アーキテクチャの概要](docs/architecture.md)と[エージェントのアーキテクチャ](agent/docs/architecture.md)を参照してください。

## 実験を実行する

[クイックスタート](hosted_docs/docs/quickstart/index.mdx)に沿ってNOCAを準備し、デスクトップを観察するタスクを実行して、回答とイベントログを確認します。

そのあと、[繰り返し実行できる例](examples/demos/README.md)からタスクを選びます。このページには、各例の内容の説明と、タスクのプロンプト、入力ファイル、準備、モデルの設定、期待される結果へのリンクがあります。

たとえば写真の色調補正のタスクでは、元の写真と編集済みの写真の組を手本にして、別の画像に同じ色調を適用します。

## エージェント

エージェントは [`agent/`](agent/) にあるPythonパッケージで、[Pydantic AI](https://ai.pydantic.dev) を使っています。コンテナイメージ `ghcr.io/nvidia/noca` として公開されていて、CLIはサンドボックスを作るときに、このイメージを取得して検証します。

- **エージェントの役割:** プランナーが手順を提案し、エグゼキューターが画面、ブラウザー、ターミナルのツールで操作し、アセッサーがタスクの要件に照らして結果を評価します。
- **承認とフィードバック:** ツールの承認と入力リクエストを設定できます。研究者は、実行中に操作を確認してフィードバックを返せます。
- **モデルの設定:** 計画と実行には、それぞれ別のOpenAI互換エンドポイントを使えます。アセッサーは、プランナーのモデル設定を使います。モデルの重みは同梱していません。
- **ツールへの接続:** [MCPサーバー](agent/docs/guides/mcp.md)のツールを接続できます。[Liteモード](agent/docs/guides/lite.md)では、モデルを使わずにコントローラーへ直接リクエストを送れます。

エージェントを単独で動かす方法は、[エージェントのREADME](agent/README.md)を参照してください。

## 実験の例

### 記録された実行を調べる

同じ色調補正のタスクをOSWorld 2.1で実際に実行した記録が、[NOCA tracesデータセット](https://huggingface.co/datasets/ssam12345/OSWorld-NOCA-Traces)にあります。実行 `weekly-2.1-full-20261119T234636Z-c15bb5c` のタスク `061` で、エージェントのリビジョンは `c15bb5c` です。これはベンチマークの実行記録です。クイックスタートの出力でも、現在のリリースを実行した結果でもありません。データセットへのアクセスは、現在制限されています。

予測7の時点で、[操作の記録](https://huggingface.co/datasets/ssam12345/OSWorld-NOCA-Traces/blob/main/osworld-v2/weekly-2.1-full-20261119T234636Z-c15bb5c/runs-a1/061-a1/20261120T090812549453Z/tasks/061/runs/20261120T090812801659Z/tasks/061/traj.jsonl)には、編集した写真を保存してファイルを確認するターミナル操作が残っています。この操作の終了コードは `0` で、出力の一部は次のとおりです。

```text
-rw-r--r-- 1 user user 8640099 Nov 20 17:14 IMG_7318_edited.jpg
JPEG (6048, 8064) RGB 596
```

同じ実行の[サマリー](https://huggingface.co/datasets/ssam12345/OSWorld-NOCA-Traces/blob/main/osworld-v2/weekly-2.1-full-20261119T234636Z-c15bb5c/runs-a1/061-a1/20261120T090812549453Z/tasks/061/runs/20261120T090812801659Z/tasks/061/summary.json)から一部の項目を抜き出すと、次のとおりです。

```json
{
  "score": 1.0,
  "predictions": 25,
  "agent_status": "succeeded",
  "terminal_commands": 7,
  "used_requests": 27
}
```

サマリーには、タスクの完了とベンチマークのスコアが記録されています。この実行では、デスクトップの操作に加えてターミナルの操作も使いました。自分で実行したときは、[タスクのイベント](agent/docs/guides/budgets-and-audit.md#audit-traces)、結果、保存された成果物を確認してください。

次の動画は、それぞれNOCAの1回の実行を記録したものです。約3分になるように早送りし、手順を字幕で表示しています。結果は、設定したモデル、タスク、対象の環境によって変わります。

### 写真の撮影場所を探す

1枚の街角の写真から看板を読み取り、Googleストリートビューで同じ景色を見つけて、座標を返します。

https://github.com/user-attachments/assets/2f68761d-dc42-4a77-93a1-262c21661948

### 2人分の列車の旅を予約する

日程、乗り換え、費用についての旅行者の条件を守りながら、予約サイトで複数区間の鉄道の旅を計画します。

https://github.com/user-attachments/assets/d3928f07-ad0a-4bce-8e09-d0762ca12348

### 動画から3D部品を作り直す

CADの作業を録画した参考動画を見て、SolveSpaceで同じ部品を作り、保存します。

https://github.com/user-attachments/assets/f2dd43c8-aed5-406a-ad79-3860633a15aa

### Overleafで共著者のコメントに対応する

ほかの著者が編集を続けている共有のLaTeXプロジェクトで、レビューコメントに1つずつ対応します。

https://github.com/user-attachments/assets/ab6fc91f-66b4-477d-a40b-54a517683398

### 心拍モニターの回路基板を直す

KiCadで、足りないアナログフロントエンドのチップを追加し、回路図でつなぎ、基板の銅箔パターンを配線します。

https://github.com/user-attachments/assets/038f621f-9bc9-4807-9cf4-c246461f04a9

## ドキュメント

| 内容 | 場所 |
| --- | --- |
| CLIのコマンド、設定、サンドボックス、VM | [CLIのドキュメント](docs/cli/README.md) |
| エージェントのインストール、設定、アーキテクチャ | [エージェントのドキュメント](agent/docs/README.md) |
| CLIのアーキテクチャとタスクのプロトコル | [アーキテクチャ](docs/architecture.md)、[CLIプロトコル](docs/cli-protocol-spec.md) |
| サンドボックスでのMCPサーバー | [MCP対応](docs/mcp-support.md) |
| 署名付きのエージェントイメージ | [署名付きエージェント](docs/signed-agent.md) |
| 認証情報の保存、SSH、ファイル転送 | [認証情報の保存](docs/credential-storage.md)、[SSH接続](docs/ssh-transport.md)、[VMとのファイル転送](docs/vm-transfer.md) |
| 開発コンテナとローカルでのCI | [開発コンテナ](docs/dev-container.md)、[ローカルでのGitHub Actions](docs/local-github-actions.md) |

## 引用

研究でNOCAを使った場合は、[論文](https://arxiv.org/abs/2612.29645)を引用してください。

```bibtex
@article{li2026noca,
  title = {{NVIDIA-Labs Open Computer Agent (NOCA)}: Secure, Scalable Computer Use},
  author = {Li, Xuelin and Pillai, Abhishek and Nayak, Samir Kumar and Chen, Yuan and
            Shrimali, Samyak and Somayajula, Sanjana and Fu, Michael and Murphy, Kris and Sessions, Nicola},
  journal = {arXiv preprint arXiv:2612.29645},
  year = {2026},
  url = {https://arxiv.org/abs/2612.29645}
}
```

## コミュニティ

- **バグの報告と機能の要望:** [GitHub Issues](https://github.com/NVIDIA/NOCA/issues)(本家)。対応できる内容は [SUPPORT.md](SUPPORT.md) にあります。
- **セキュリティの脆弱性:** [SECURITY.md](SECURITY.md) に従ってください。公開のIssueは作らないでください。
- **貢献、行動規範、運営:** [CONTRIBUTING.md](CONTRIBUTING.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[GOVERNANCE.md](GOVERNANCE.md)、[MAINTAINERS.md](MAINTAINERS.md)

## ライセンス

Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.

NVIDIAが書いたコードは、Apache License 2.0で提供されています。全文は [LICENSE](LICENSE) にあります。第三者の構成要素には、それぞれのライセンス条件が適用されます。

構成要素ごとのライセンスと関連文書の一覧は、[英語版の「License」](README.md#license)を参照してください。

## 外部から取得するもの

このソフトウェアは、外部のソフトウェアやデータなどを自動的に取得、利用します。取得するものはこのソフトウェアには含まれず、それぞれの規約とライセンスが適用されます。規約とライセンスの確認と順守、取得するものの安全性や用途に合うかの確認は、利用者の責任です。このソフトウェアは現状のまま、無保証で提供されます。

ここに書いたのは要点だけです。正式な免責文と取得元の一覧は、[英語版の「External materials」](README.md#external-materials)を参照してください。
