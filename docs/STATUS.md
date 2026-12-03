# STATUS

每個對話一節，**每做完一步就更新並推送**（`ci/status-update.sh`，見 main 的 `docs/HANDOFF.md`）。只改自己那節，`<!-- BEGIN/END -->` 標記不要動。

最後更新：2026-12-03 21:19 +0800（C0）

<!-- BEGIN C0 -->
## C0 協調（WP0）

- 目前在做：**暫停中（2026-11-15 使用者要求）：C1–C4 全部先停，使用者要先討論方向（是不是想得太少）；C0 已通知四個對話停在安全點、不 push、不開 PR、不觸發 workflow，等通知再繼續。** CRA 規劃筆記與對話紀錄已依使用者要求轉給 sca-center（內部用，不進公開 repo）。**CRA 逐條涵蓋對照表完成**（代理依 OJ L 2024/2847 原文，107 條：已涵蓋 4、部分 47、只規劃 10、沒有 6、非工具範圍 40；網頁 artifact TXofJgJgFbVERrYHeBBQPt，私人；已轉 sca-center；全公司規劃由 sca-center 寫、待使用者答覆）。待使用者逐條決定範圍後再重排 C1–C4。之前：**14:10Z：main 上三平台 dev run 還沒開始**（C4 狀態 waiting，疑似卡權限確認；已請使用者查看、已提醒 C4；C3 等三個公開後跑 dry_run）。WATCH_REAL_ISSUES off，16 個真實 Issue（#149–#164）開著。**#141 M7d-1 已合併（e9d8ced；Jetson 驗收 43716540322／43716549556 success、標準答案 24 項 OK；C0 看過 f20737f..3c22c35）**，C1 的 M7f (5) zip 時間戳修正 #165 已合併（ca6b872）；**T-06 設計 C0 同意**：release scan 鏡像壞或過期維持 FAIL（watch 記 GAP）、ATTENTION 門檻 36 小時、PR-1（mirrors.sh／feeds.sh／cisa-kev.sh）先做、PR-2（scan.sh）排在 version-state 與 T-14 後、repo 不寫 sca-center 實際部署路徑、grype 比對不得自動更新要有測試；sca-center 回覆：內部已同步 euvd（內含 CISA KEV），只缺 grype-db（約半天到一天）；內部 DT 5.2 有 NVD／OSV／EPSS／KEV（CISA＋ENISA），finding 有 isKev；已轉 C1：子路徑可覆寫、KEV 可指單一檔、3 天 GAP／FAIL；待使用者：要不要請 sca-center 加 grype-db 同步；原則：客戶／外部文件不帶內部路徑，內部存檔可帶。之前：**第一個韌體 Release 已發布**（firmware-demo/2026.11.15，60b07ed，14 附件，dt OK；C2 打 tag）。C3 dry_run 43702639211：板子 KEV 0、廠商 0、韌體公告 6（含 INTEL-SA-01372：CSME 只比版本線、平台不符，已寫進規則筆記 #147，平台條件列第二階段）、Intel 微碼 6、支援期限 4。**使用者決定韌體 12 個照開（待人審清單）**→ 12:18Z WATCH_REAL_ISSUES=on，C3 手動 real run。三個新平台 dev 仍是 draft（dev.yml 不把既有 draft 轉公開；C1 #148 修，unit-tests 失敗是 test_report_diff zip 時間戳已知不穩定、已重跑）→ **#148 合併前 C0 先把開關改回 off**，dry_run 看新平台 would_open 再開。C4 已恢復回應（使用者轉達）：在最新 main 上逐一跑三平台 dev run 對照標準答案。待合併：#139（M7d-5，Jetson 驗收綠，和 main 衝突待 C1 併 main）、#138（M7d-3a，等 C4 標準答案＋dsc）、#141（M7d-1，接受 C1 兩輪驗證，等 Jetson 驗收）、#127（M7d-4，等 C4 標準答案）、#130（PR-2 排隊）。之前：**D-063 第一階段端到端優先**（使用者同意、經獨立審查代理修正；PR #117）。WATCH_REAL_ISSUES：04:36Z 設 on → 04:44Z **暫時改回 off**（期間沒有排程 run），原因：main 上的 dev 排程或 C4 重驗會把 3 個新平台發成公開 pre-release，既有 KEV 會一次開一批 Issue；等 C4 發布後 C3 dry_run 看 would_open，C0 決定照開或重建基準再開。分工：C1 做完 M7d-1／3a／4 → T-06；C4 重驗三平台＋release 草稿 → version-state → T-14；C3 韌體監控照實標示＋vendor-watch 限縮 → 韌體進監控設計（與 C2）→ 儀表板實作（#116 設計待 CI）→ T-12；C2 韌體進監控設計 → T-04（T-14 之後），PR-2 做完不合併。main 96ec1bc（#113 合併）。之前：**已恢復（2026-11-15 重開機後，使用者同意 D-060 順序）**：已通知 C1–C4 恢復。順序：(1) **M6 #97 先合**（C4 併 main 4f64db7 → CI → C0 對 36fad69 看差異 → 合併；之前 C0 不合併其他 PR）；(2) C3 第 3 步：11-15 01:17Z 排程**沒觸發**（04:06Z 查，watch 最後一次 schedule 是 11-14 07:36Z），C3 查原因後手動 dry_run → C0 看 would_open → 設 WATCH_REAL_ISSUES=on；(3) **docs-batch-5 PR #111**（D-051 補、D-054～D-060，head 16a321a）排在 #97 之後；(4) 再做 M7d（C1 先交設計）、M7e。M7f 新增三項（D-060：OpenChain 檢核表對照、sbom-tools 交叉驗證、程式碼完整性／EN 304-623）。重開機後 C0 scratchpad 已清空（私人 BIOS 檔 privbios 隨之刪除）。之前：**暫停中（2026-11-14 使用者要用電腦）**：C1–C4 **都已暫停**（C1 7ba88a9、C2、C3 064bfe0、C4 dde72fb；本機沒有代理／測試／下載）；GitHub 上的 CI／排程照跑；#109 已合併（507251b，C1 暫停中，恢復時再通知）；#110 已合併（4f64db7，C2 暫停中，恢復時再通知）；#97 又和 main 衝突（只 PROVENANCE），恢復後 C4 再併；C0 只做 GitHub 端的看 diff／合併。之前：**M2 正式驗收完成**（正式 Release orin-nano-demo/v39.2.0-demo1、v39.2.1-demo1，0be7bc2，各 20 附件，標準答案 24 項、independent OK；C1 照 D-052 核對）；C3 開始基準日第 1 步；驗證 M6 #97；之後 #98、#96、#93 複驗
- 分支／PR／commit：main 4f64db7（10a9c82 的 main CI 43554139708 綠）。已合併：**#110**（規則表第二批 7→11、segment 欄位與資料中心提示句、c2-bios-discovery.md；C0 驗證通過、修正 9101bfa C0 看過）、**M7c-2 #109**（D-035 依據類型與位置、沒有類型擋閘門；C0＋C1 兩份驗證通過、Jetson 2991 筆 build-record；修正 178a81f C0 看過）、**#108**（D-058 補充：AMI 廠商規則一律不輸出 not-affected、BIOS 層級揭露、存活突變補測；C2 預驗＋C0 看 diff）、**M7c-1b #107**（客戶版 VEX 帶被參照元件、VEX 狀態對照文件；C0 直接審閱）、**#106**（D-058 AMI 核心版本：FID 讀取、低於修正版給 affected 建議、不輸出 not-affected；C0 驗證通過應修 0：4 樣本獨立腳本一致、fuzz 0 not-affected、突變 25/27；unit-tests 一次失敗是 test_report_diff zip 時間戳 2 秒跳格〔M7f 已知〕，重跑綠）、**M7c-1 #105**（未判定列輸出 VEX、閘門不變、dt_writeback 略過、客戶版中性句；C0 驗證通過應修 0，含 821 次 gate 差分、Jetson 驗收 run 兩份 vex.gate 與正式 Release 相同；建議 1–4 轉 M7f）、**#104**（AGESA 1.2.0.12、firmware.yml 公告網址、PSP 標題不寫 ` @0x`；C0 直接審閱＋自抓 AMD-SB-7064 核對）、**M7b-4 #98**（D-054 bootloader GAP、C-kernel-boot、版本核對走 scan 結束碼、FAIL 不降 GAP；驗收 run 43547239404／43547241948 綠，草稿 20 附件、標準答案 24 項、independent OK，對正式 Release report_status／vex.gate 不變；已有正式 Release 的 tag 建同名草稿 GitHub 接受→M7f 參考）、**#102**（D-043 (2) 規則表第一批 7 筆，只給建議）、**#103**（md_safe 斷開 Issue 參照）、**#101**（md_text 改用 md_safe＋Issue 參照斷開，POST /markdown 實測）、**#93**（T-10 上線前必做：法定倒數不能靜默停掉；兩輪 C0 驗證 → 已修；GitLab 線暫停）、**#96**（公告比對報告與跳脫收尾；C0 驗證 1 項測試缺口 → 已補）、**#100**（公開 repo 狀態 Issue 加 demo 標籤）、**M7b-3 #95**（run-params.json、分層重跑沿用原掃描列／該有沒有寫 GAP、status.tsv 重複列取最嚴重）、**M7b-2 #92**（判定不讀說明文字；C-dt-feeds FAIL 至少 GAP）、**#94**（放行前支援期限 Issue 也只算不寫；C0 決定）、**#91**（T-16 GitLab watch 手動入口與演練；C0 驗證不通過 1 項 → 已修、C0 複核）、**#85**（T-10 art14 GitLab 版：倒數只取可信成員紀錄留言、逐案隔離、token 權限先查；沒對真實 GitLab 驗證）、**M7b #73**（版本＝tag 加獨立來源：sources.yml l4t_release 對掃描 L4T 版本；Jetson 驗收 independent OK）、**#84**（T-23 GitLab 範本接 support.py；C0 直接審閱）、**#74**（T-05 GitLab 後端：confidential 寫死、quick action 擋在寫入前、token 只送 API 主機；沒有對真實 GitLab 驗證）、**#72**（GitLab 範本 P1：先驗再傳、手動試跑不寫入、NOT_RUN exit 3、MR 去重；C0 驗證不通過 3 項 → 已修、C0 複核）、**#71**（M8 後續：art14 演練標示範專案、stateless plan 限制與測試）、**M8 #69**（B1 第 14 條通報演練、B2 支援期限／EOL 每日檢查）、**M7a2 #65**（validate_table 支援 vbios 列、mirror_info、公告編號限數字；C0 直接審閱）、**#61**（GitLab release-meta 補 --notes，C0 直接審閱）、**M7a #58**（D-055 欄位、精靈覆寫版本、new-project 不帶範本值、#25 #26；Jetson 驗收 24 項通過、missing_fields 55→52／53）、**#60**（供應商 SBOM 後續：重複列降級、供應商 dumpling: 標記改名、md_safe 跳脫 @／實體）、**#59**（D-043 (1) NVIDIA vBIOS 公告比對，對照表待負責人確認、全部 NOT_ASSESSED）、**#50**（掃描層：核心判定階段與沒人消費的狀態列沒做完時降 GAP、D-044 例外靠 meta.json 標記、list.json 壞掉算 GAP）、**#54**（供應商 BIOS SBOM 最小正規化、firmware-dt 判定改嚴）、**#49**（每日監控 M2 後續：dry_run 真值表測試、skipped Release 降級、Issue 外部字串淨化含 HTML 實體；C0 驗證兩輪＋聚焦複驗）、**#48**（CSE layout Size 0x60＋D-053 表尾，C0 驗證＋私有檔複核通過）、**#46**（D-043 (1) Intel 微碼公告比對、CSME CPE，D-051）、**M5 #47**（GitLab 範本，C0 驗證不通過 1 項已修、C0 看過 diff）、**#42**（M2 後續：BSP 輸入不適用限 customer／upstream-vendor、比對順序測試、pipeline_result 區分不適用／未執行，recorded 標記）、**文件批次 #41**（D-034～D-053＋第二台接手，驗證初版 1 項應修已修、複驗通過）、**M2 #40**（2026-11-13，兩份驗證通過、CI 綠）、M1（#9）、M3（#14）、M4（#28）＋修正 #32、**D-042 AMD／新世代 CSME #39**（2026-11-13，驗證報告貼在 PR）；文件批次 #13、#15。C0 文件批次：#41 已合併，DECISIONS／HANDOFF 以 main 為準；下一批 `wp0/docs-batch-5`（已推送 ce9d872：D-051 補「版本清單 family 矛盾時不推定」；worktree `$AGENT_TMP/dumpling-wt-c0-docs`；已推 4c869cd：D-057 補「;」拒收與 DT 並存、D-059（D-046 BIOS）、D-051 補、D-054、D-055、D-056、D-057（M7c 拆分與 Q1–Q6＋M7c-2 補充）、D-058（AMI 核心版本＋#106 後補充）；自然時機再開 PR）
- 代理：無（#110 C0 驗證完成：通過，應修 0；AMD 7033／7014 逐值、linux-firmware sha256 與 8 組對應相符；0x8012 在 2 份 AM4 樣本都中）。#109 C0 驗證完成：通過，應修 0（報告已貼；閘門 803 次差分無殘差、Jetson 2991 筆 build-record）
- CI：C0 無。C1 的兩個 Jetson release run 與 C3／C4 的 dev run 由各自的 STATUS 記錄
- 各對話現況（細節看各節）：
  - C1（第二台）：M7a #58、M7a2 #65、M7b 第一項 #73 已合併。M7b-2 #92 已合併；M7b-4 在 wp1/m7b4 進行中（Q4 version_state、#58 三項、#20 B-disk-partitions 已 commit；D-054／C-kernel-boot 代理做中；對 WP7 的影響已轉 C4）；**M7b-3 PR #95**（7587d8f：run-params.json、分層重跑沿用原掃描列、status.tsv 重複列取最嚴重）M7b-3 #95 已合併。**M7b-4 #98 已合併**（a1fe821）。M7c 範圍已同意（D-057：M7c-1 未判定列輸出含客戶版、M7c-2 D-035 依據；Q5 路徑安全、OpenVEX 帶依據、資料結構可逐核心），**M7c-1 #105 已合併**；C0 決定：(a) 客戶版 affects.ref 懸空 → #105 後另開 M7c-1b（客戶版帶精簡 components），(b) 客戶版不另加 NOT_ASSESSED 屬性、靠 in_triage＋固定句並寫進文件；**M7c-1b #107 已合併**；M7c-2（D-035 依據）設計已同意（D-057 補充 05f45a2：客戶版只帶類型、OpenVEX 嚴格格式、design-doc 限長、閘門基準另存 before_d035），**M7c-2 PR #109**（4f9ba1d，D-035 依據；兩份驗證都通過；C1 推修正 commit（A1、A2、B3、GATE 行別名項、(5)(6)、DT 說明句）後 C0 看最後 diff 合併；客戶版 build-record 句改「build artifacts」〔INTERNAL_WORDS〕、location 拒收 ; 與控制字元、DT 優先於 annotation 時算沒有類型、閘門基準 before_d035 8 組）；驗收改用 #105 run 的掃描資料、cra_report 正式入口、設定複本 role=supplier（Jetson 正式流程不產客戶資料包；「沒有示範專案產客戶包」記 M7f）。M7f 並行。M7b 其餘拆成 M7b-2（判定不讀說明文字：A-source／C-dt-feeds／C-mirror-freshness＋report_diff 7 處／kernel-boot.json）→ M7b-3（刷機包 run-params.json、分層重跑帶原掃描列、status.tsv 重複列統一取最嚴重）→ M7b-4（D-054 bootloader GAP、C-kernel-boot GAP／ATTENTION、product_version_check GAP 走 scan 結束碼（platform_scan 共用函式）、#58 三項、a.run[0]、#20 步驟改名＋相容）。C0 回覆 Q1–Q5 全同意；C4 平台會變 GAP，合併前 C0 轉告 C4。正式 tag 等使用者
  - C2（第二台）：#102、#103 已合併；main 10a9c82 自查 2267 passed、cmark-gfm 渲染連結／參照 0。**#104**（規則表後續：AGESA 1.2.0.12〔C0 自己抓 AMD-SB-7064 核對相符〕、firmware.yml 公告網址、PSP 標題去掉 ` @0x`）已合併（listed 是公告表格列的 AGESA 日期，和其他列一致；說明隨 AMI PR 補）。AMI 核心版本設計已同意（D-058：低於修正版給 affected 建議、第一版不給 not-affected），**#106 已合併**；AMI 後續 #108 已合併；C2：**PR #110** 規則表第二批（7→11 筆，Intel 01315／01209／01152＋15.x、AMD 7033＋7014 資料中心微碼；PSP／FSP 公告無版本不收；含 c2-bios-discovery.md；預驗通過）C0 驗證通過；合併前：segment 列舉欄位＋datacenter 固定提示句、微碼的 affected 說明、cpuid-status 與 basis 不矛盾、兩個存活突變測試；C0 看 diff 後合併；0x8012 可能是 CPU 層級誤報，需負責單位確認，(2) D-046 BIOS 調查完成、C0 決定記 D-059（金鑰指紋人工核對後固定、共用 gpgv 驗簽、新資料夾＋status: candidate、ASUS／NUC／NVIDIA 工具需人工；實作等 C1 發現介面），(3) 5674 等使用者。需人工：INTEL-SA-01152／01209／01280／01315／01372 用瀏覽器直接核對、7 筆規則改 confirmed（負責單位）。5674 確認後的對照表 PR 等使用者
  - C3（第二台）：#93 已合併，**GitLab 線暫停**（等內部環境＋GITLAB-PORT 內部驗證清單）。#101 已合併。主線：基準日第 3 步（明天 01:17Z 排程 dry_run 一天 → 回報 would_open → C0 設 WATCH_REAL_ISSUES=on）；小 PR：match.py md_text 改用和 C2 md_safe 同一套規則
  - C4（第二台）：**M6 #97** C0 驗證通過（high）；驗證後的修改 9965aeb 和 shellcheck 修正 b79087f 已推，CI 五項綠。#98 合併後只有 docs/PROVENANCE.md 衝突，已請 C4 用 git merge 併 main，C0 核對差異後合併。M6 合併後另開 PR：三個平台的 scan.sh 照抄 version-state 那段，連同標準答案一起重跑，開工前先告訴 C0 會動哪些標準答案
- 下一步（新 C0 接手後）：
  1. （完成）M2 #40 合併（cc7d101）
  2. （完成）M2 正式驗收：release run 43531550072、43531550316 綠，C1 核對通過；文件批次 #41 已合併；C2／C3／C4 已通知
  3. （完成）#39、#48 已合併；私有檔驗證與複核由 C0 用使用者提供的 3 份樣本完成（暫存在 C0 的 scratchpad，待使用者決定刪除）
  4. 監控 real Issue：基準日第 1 步完成（run 43545897997：feeds 全 OK、4 份 SBOM、KEV 56、廠商 150、would 開 0、狀態 12.9%；C0 核對 artifact）→ **第 2 步基準已建立**（run 43546430781，狀態 Issue #99，4d015d7＋兩個正式 Release，KEV 56；沒有開出其他 Issue；支援期限閘門生效；#99 補 demo 標籤＋小 PR 讓公開版狀態 Issue 自動加 demo）→ 第 3 步排程 dry_run 一天（明天 01:17Z）→ 手動 baseline → 排程 dry_run 一天 → C3 回報會開哪些 Issue → C0 才設 repo 變數 `WATCH_REAL_ISSUES=on`
  5. M7：照 D-056 拆成 M7a～M7f（C1），每個 PR C0 派獨立驗證；M7c～M7e 改 Jetson 標準答案前要先經 C0 同意
  6. M7 之後：T-14（C1：scan.sh 加選項改連既有 DT，不傳照舊臨時 DT；做好後 C3 改 GitLab 範本）；D-046 新版本加入逐步自動化（先 Jetson／C1，再 C4 其他平台、C2 BIOS、C3 監控偵測；附手動步驟手冊）
- 給 PM／法務的待決定：VEX 發行閘門要不要分層（D-030）；附件 III／IV 分類、CVD 政策內容、單一聯絡窗口（D-032）；第 14 條期間計算（1182/71，C3 的 ART14.md）
- 方向檢查（2026-11-14，對照 PLAN 目標與 M1–M8）：M2 的驗收「打 tag 後全程跑通、產出正式 Release」還沒做到（沒有任何正式 tag），M6 也卡在重跑，兩者都在等使用者。調整：C2 在 advisory-polish 之後改做 D-043 (2) 規則表（AMD-SB／AMI-SA／INTEL-SA，現在 AMD 全 NOT_ASSESSED）；C3 的 GitLab 程式收在 #91、t10b，之後等內部環境，主線回到公開 repo 的第一次真實基準；C1 的 M7 照舊。C0 自省：PLAN 要求派代理時指定 effort（判定邏輯與其驗證用 high），之前的驗證代理都沒有指定，從現在起補上
- 機器：2026-11-14 使用者反映 CPU 近 80°C；查到 C0 的 #95 驗證代理留下的 python3 空轉約 8 小時（cwd dumpling-tmp-c0-verify-95），已停掉；之後每個驗證代理結束都檢查殘留程序。
- 使用者決定（2026-11-15）：同意 5674 初審（NVIDIA 5674 判 not_applicable，已通知 C2 插隊做對照表 PR）；**已刪** wp1/m2-spike 的 6 份 actions 快取（快取總量剩約 1.7 GB）與已合併分支 wp3/csme-new、wp1/m7a-fields、wp1/m7a-report、wp1/m2-pr-draft（C0 執行）。
- 2026-11-15 續：(1) C1 M7d 設計同意（4 個 PR；Q1–Q7 決定記 **D-061**，含釐清 D-038：候選列可依 K1 排除；coverage 改 ATTENTION 但不得放寬閘門），#111 現在 D-051 補＋D-054～D-061（head e853eba）；(2) C3 第 3 步：11-15 排程是 GitHub 延遲不是沒觸發；手動 dry_run 43675426062 會開 16 個 dev KEV＋3 個支援期限 → **使用者選重建基準納入 dev**：#99 移除 watch-state 並關閉（不刪）、baseline 先 dry_run 給 C0 看再實跑、再一輪 dry_run 預期 KEV 0 → C0 才設 WATCH_REAL_ISSUES=on；(3) 使用者同意本機裝 **sbom-tools v0.3.0**（只當驗證對照、不進 CI）：tar sha256 3817fbc0…7b24 與 GitHub asset digest 相符、SLSA provenance＝publish-crates.yml@v0.3.0；本機沒有做簽章密碼學驗證（gh 2.46 無 attestation、沒有 cosign）；(4) wp1/m7c2 遠端分支已不存在（合併時已刪）。C2：5674 對照表 PR，之後程式碼完整性調查筆記。
- 2026-11-15 合併：**#97 M6**（fff33a5；C0 核對 +/- 行與驗證過的 36fad69 逐位元組相同、50 檔）、**#111 DECISIONS 第 5 批**（8334eb9，D-051 補、D-054～D-062；D-062 GitHub Pages 靜態儀表板交 C3，監控上線後先交設計）、**#112** C3 WATCH.md 新 Release 既有 KEV 與重建基準（c716bd5，C0 直接審閱）。進行中：C3 重建基準實跑（C0 核可 dry_run 43676237339：84 筆基準、6 份 SBOM、支援期限 4）；C4 三個示範專案在 fff33a5 dev run 對照標準答案＋PROVENANCE 補 dsc；C1 M7d-1／M7d-3a 代理在跑、M7d-4 等實際數字（AI NAS 標準答案會改）、M7d-3b 同意（D-061 (8)）；C2 #113（5674 確認）C0 獨立驗證中、firmware-fetch 一次 curl exit 35 待重跑；C2 M7f 程式碼完整性調查筆記 wp3/code-integrity-survey，C0 決定 ETSI 只用免登入官方位置、NOT_ASSESSED 不升整份 ATTENTION、測試金鑰只收公開指紋；PR-2（Intel FIT）可先做、驗證後依完成順序合併（只動韌體檔）。待使用者：python3.14-venv（C2 測試腳本建不起 venv）；三封信建議是否轉 sca-center 對話；盤點表→project.yml 匯入、開案表對齊範本是否排入計畫。
- 2026-11-15 續合併：#115（C2 程式碼完整性調查筆記，ETSI EN 304-623 v0.0.12 由 labs.etsi.org 匿名取得）、#116（儀表板設計，C3 開始實作）、#117（D-063、D-064、D-062 更正）、#118（WATCH.md 韌體只有廠商層級）、#119（#113 兩項建議＋_parse_utc 擋 24 時）、**#121**（D-064 B：廠商×CVE 一個 Issue；C0 獨立驗證通過應修 0，報告已貼）。main 33da59c。等：#120（D-064 A，等 C4 確認板子廠商）、#122（韌體進監控設計；C0 決定 §9：鍵＝slug@韌體版本、讀不到版本用 sha256＋GAP、同版不同 sha256 列需注意；公告 Issue 一則一個並寫「建議受影響（初步規則，待人審）」；ns5x 只跑 Grype；第一個 firmware-demo tag 由 C2 在 C0 看過 would_open 後打）。WATCH_REAL_ISSUES 仍 off。
- 2026-11-15 下午合併：#122（韌體監控設計）、#123（F1 collect；C0 驗證不通過 3 項→修好、not_watched source=meta 須寫原因）、#124、#125（C1 小修）、#126（儀表板；C0 驗證不通過 2 項→修好）、#128（F2 match；C0 驗證通過）、#129（tiers 說明＋新格式）、#131（偶發失敗：假金鑰撞暫存路徑）、#132（狀態大小只停韌體、KEV 照常；C0 裁定 (A)）。驗證通過待合併：#127（M7d-4，等 C4 在分支加 AI NAS 標準答案）。驗證中：M7d-5（0caa298，C0 驗證 07b9154＋看 diff）。進行中：C1 K1 標頭缺陷修正（stable-git＋部分樹，CI 輸出影響 0；一次性允許第 3 個寫程式代理）、M7d-1 驗證、tiers 明確寫 0（K1 後）；C2 rematch 修 2 項（md_esc 全面、SC2015）、#130 排隊；C3 T-12 修 2 項；C4 多項待回（#120 廠商清單、#127 標準答案、dsc PROVENANCE、三平台 main 重驗）。Pages 待使用者開啟（#126 已合併）。新規則：代理任務說明一律禁止略過 hook（記憶）。
- 卡住／等決定：D-059 金鑰指紋（3mdeb、Ubuntu archive）實作時要人工對照兩個獨立來源核對（使用者或負責人）；刪 wp1/m2-spike 的 6 份 actions 快取（約 7.5 GB，使用者決定）；已合併分支 wp3/csme-new、wp1/m7a-fields、wp1/m7a-report、wp1/m2-pr-draft 要不要刪（C1、C2 刪分支都被權限擋，使用者決定）；5674 初審意見要負責人確認（使用者）；正式 tag（使用者自己推或放行 C1）；C4 重啟重跑腳本（使用者在 C4 對話同意）；wp3/csme-new 刪不刪；私有 BIOS 檔刪不刪。記憶體：兩次「記憶體不足」中止（C0 的 #50 驗證代理、C4 的派送腳本），但 /proc/pressure/memory 累計只有約 3.5 秒、可用記憶體約 21 GB、swap 用了 1.3 GB，系統層面看不到持續的記憶體壓力
- 代理上限（D-048，C0 依第二台實測調整：16 執行緒、23 GB、負載 0.2）：每個對話 3 個（2 寫程式＋1 驗證），整台 10 個；負載 >12 或可用記憶體 <4 GB 不開新的。已用訊息通知 C1–C4
- 第二台接手檢查（已完成 2026-11-13）：local.env 五個變數、forbidden.txt（含主機名與 Windows 路徑）、`$REPO_MAIN` 在 main 已 pull 到 26a6377、pre-push hook、user.email 是 noreply、`$SCA_CENTER` 有 25fa89a、gh 同一帳號都 OK。tmux 未使用（五個對話是各自的 Claude Code 視窗，名稱 c0–c4，跨對話訊息可達）
- 主要主機舊環境：使用者同意刪除（2026-11-13）。新 C1、C2 確認可以刪（分支 SHA 已在 origin 核對：wp1/m2 877ffbc、m2-pr-draft d3efdc8、amd-psp ebac3e9、csme-new 61e8ef7、supplier-normalize 8a960c0）。已通知 c1-old、c2-old 先自己檢查再移除各自的 worktree 和暫存，最後由 c0-old 檢查整個 clone 後刪 repo。**範圍只限 dumpling-* 項目**：主要主機的 `$AGENT_TMP` 和 sca-center 共用，不刪整個資料夾（c0-old 指出，HANDOFF 已補 f9e8d70）；`dumpling-heavy.lock`、`~/.config/dumpling/` 保留。c0-old 刪之前會直接向使用者確認範圍；等 c0-old 回報
- 2026-11-16／17：**使用者要求 C1–C4 全部暫停**，先討論 CRA 範圍是否太窄（C1、C2、C3 閒置；C4 11-17 確認停在 #97 之後、三個示範 dev run 沒觸發、wp7/adapters 2f9d177 乾淨）。C0 做了 CRA 逐條對照表（107 列：已涵蓋 4、部分 47、只規劃 10、沒有 6、非工具範圍 40；私人頁面，不進 repo），等使用者逐列決定第一階段／第二階段／其他部門。sca-center 轉述的 repo 分工（sca-center 正式版、dumpling 單向同步、公司 CRA 文件由 sca-center 寫）**待使用者確認**後才記 D 編號。C0 唯讀比對 sca-center 25fa89a 之後的變動：8 個 PR，複製過又改的 29 檔、新增 17 檔（含 #223 CSAF 草稿、#224 板子完整性／更新通道／記錄檢查、#221 核心可利用性建議）；恢復後第一件建議是從 sca-center 同步，做法先給使用者看。外部工具評估（只當參考）：cra-agent 低（第 14 條期限理解錯）、TARATool 高（補 A13-2／A13-3 風險評估；注意 PDF 攻擊樹送外部渲染、GPLv3）、cra-scanner 低。11-17 舊 C0 程序（被 Ctrl+Z 凍結）經使用者同意結束，C0 改由新程序接手。
- 2026-11-17 續：使用者確認 **D-065**（sca-center 正式版、dumpling 單向同步只帶公開資料、公司層級 CRA 文件由 sca-center 寫）、**D-066**（同步四批：S1 核心比對 C1 → S2 可利用性第 2、3 層 C1；S3 板子檢查 C4；S4 CSAF 修補公告 C3；fc8c8e2 備援下載 C1 先做；每週一 C0 比對上游；C4 示範 dev run 等 S1 後）、**D-067**（首頁只描述功能，repo 簡介已改、README 走 #167），都在 PR #166。**C1–C4 已恢復**（各自收到新優先順序）。main 單元測試從 11-16 起紅：#141 的 test_kernel_single_baseline／test_cra_kernel_gap 把 support_check 的 today 寫進標準答案；C0 代理在 wp0/test-today-fix 修（只動測試），合併順序：測試修正 → #166 → #167。
- 2026-11-17 合併：**#170**（cece9be，日期測試修正，main 恢復綠）、**#127**（a896a5a，M7d-4＋C4 的 AI NAS 標準答案 31b0d5d）、**#166**（c30fb0e，D-065～D-067）、**#167**（37b8909，README）、**#168**（60b9cbb，dsc PROVENANCE）。等合併：#169（C3 支援期限合併＋用詞，C0 驗證通過、補件已看；CI rerun 偶發 test_platform_plan 撞名→轉 C1）；#138（C4 處理 note 衝突中）；#172（S3 板子檢查，驗證不通過 1 項→lockdown=absent 保留 low 寫成例外＋補測試，C0 看過 30cf876）；#171（S1 前的 fc8c8e2 備援下載，驗證通過，C1 補 3 測試＋5 處說明）。驗證中：#130（C2 Intel FIT）。進行中：C1 S1（wp1/s1-kernel，符號連結判 unproven 與上游刻意不同，已通知 sca-center）；C3 S4 PR-1（CSAF）。待使用者：同步模式 A（複本＋每週同步）或 B（只用 sca-center 公開版）；16 個示範 Issue 留或關；板上收集腳本要不要帶。
- 2026-11-17 下午：合併 #169（支援期限去重＋用詞）、#171（fc8c8e2 備援下載＋補件）、#172（S3 板子檢查匯入端）、#173（偶發撞名）、#138（M7d-3a boot config，C0 補派驗證通過）、#130（Intel FIT，basis 依狀態）、#174（三平台 version-state）、#175（S4 CSAF 工具＋4 項修正保留）、#176（SUBLEVEL＋缺標頭 GAP）、#177（D-068 M9 六層 SBOM、D-069、D-070 aisbom／Semgrep 條件）、#178（M9 N1 設計）。WATCH_REAL_ISSUES=on（使用者 03:17Z 設）；第一次開 Issue 是 11-18 01:17Z 排程，預期 9 個，C3 核對。使用者決定 D-071（PR #180）：上游原有問題只回報不修、S2 暫停、sca-center 在 dumpling 測試完後打包乾淨版本（打包前問使用者）；已回報 sca-center：符號連結判 absent、csaf 4 處、DT autoCreate／權限註解、source_tree 只比主.次、kernel_boot 漏傳 --k1-config、rename 表新舊檢查。進行中：C1 S1 開 PR；C3 #179（S4 PR-2，預驗中）；C4 等 S1 後跑 dev run，M9 N1 已合併；C2 待指派。待使用者：無。
- 2026-11-17 晚：再合併 #179（S4 PR-2 監控接 CSAF 草稿）、#181（S1 K1 同步）、#182（儀表板 CSAF 區塊）、#183（GitLab T-24）、#184、#185（T-06 PR-1 內部鏡像）、#186（S4 接線：正式 Release 比前一版；舊格式 NOT_RUN、semver＋自然排序）、#187、#188（D-072 inventory: 命名）、#189（wp7 notes 不帶網址）、#200（SBOM 根名稱不帶路徑）、#201（Release body 網址統一改寫）、#202（原始碼 SBOM 相對路徑＋最後保險）、#203（GitLab payload 說明必要）、#204（韌體 Release 也改寫）。今天共 33 個 PR。三個平台 dev run＋release 草稿全部完成（rpi 44034643050、rock 44037426757、ai-nas 44059629464）；ai-nas 403 原因：body 含 https 網址（診斷 44051748503）。Jetson not_affected +274 已由 C1 逐筆解釋（樹外模組建置紀錄 184/184 完整，標頭判定）。D-071：上游問題只回報；四支 tools/cra 報告／VEX 程式凍結，等乾淨版本；已回報 sca-center 約 15 項。sca-center 確認四個機器讀取路徑不變、zip 會先加 manifest.json、已緩解改 exploitable＋workaround_available（換版時 C3 儀表板必須同步分開計數）。進行中：#199（T-14，等 Jetson 草稿 jcmp 與 C1 OK）。待使用者：GitHub Pages、python3.14-venv。明天 01:17Z 第一次正式監控（預期 9 個 Issue），C3 核對。
- **2026-11-17 晚：使用者決定這禮拜暫停 dumpling 開發，資源移到 sca-center。** C1–C4 收工（推到自己分支、不開 PR、停代理、寫 STATUS）。已上線的每日監控照常跑，不停。停的位置：第一階段剩 T-06 PR-2（wp1/t06-pr2：等上游 sca-center #245 合併後同步 grype_db_update_mode；斷網實跑 44088390117 證明抓得到洩漏，另有 Cloudflare／Fastly／169.254.169.254 連線待查，診斷 run 44097431503）、明天第一次正式開 Issue（C0 自己看）、收尾重打 Jetson tag（先 v39.2.0 再 v39.2.1）。今天再合併 #199（T-14）、#205、#206（T-14 收尾）、#207（T-04）、#208（T-06 第 2 層 workflow）、#209（GitLab 常駐 DT 接線，預設關閉，打開前要 T-07）。sca-center 試用包 bbe75e1 本機試接：不能直接替換（16 介面、14 行為），疑似內部資料位置已回報；採用規格 A／B／C 已傳 sca-center，等使用者決定。
- 2026-11-17 晚（暫停中）：C1–C4 全部收工。上游 #245 已合併（31fd8f0），恢復後 C1 照它同步。斷網實跑 Grype 以外的連線＝上游 tools/e2e/sandbox.sh 的沙箱自我檢查（連 pypi.org、169.254.169.254 證明沒有網路），已告知 sca-center。sca-center 轉述使用者決定（待使用者在 C0 確認後才記 D）：照採用規格 A／B／C 收進上游，A7–A9 韌體線先不收（換版時 dumpling 要保留自己的韌體工具）；順序＝先修回報的上游問題（約 1.5 天）→ 第 1 批 A3–A6、A10、A11、A13、A15、A17、B7、B11–B13、B16–B19（含 scripts/e2e 輔助程式）→ 第 2 批 B1–B6、B14、B15、B20；差異：B3 由 RD 在 P1 表選依據類型、B14 只套客戶版（內部 P1 表保留中文）；命名空間改中性，對照表會先和 C0 確認。
- 2026-11-18（暫停中）：使用者確認測試與 config.example.json 裡的 EX-J100、EX-J200、EXCO-SA- 編號是**虛構範例**，不是公司真實型號，不用清理；repo 維持公開（私人 repo 會扣 Actions 分鐘數，每日監控會停）。csaf_advisory 兩批 8 處的 file:line 清單已補給 sca-center（對照它的 PR #248）。
- 2026-11-24（暫停中）：每日監控第一次正式開 Issue 是 11-17 09:12Z 的排程（#190 KEV 彙總、#191–#198 支援期限，共 9 個，和預期相同）；11-18～11-23 每天成功，新開 1 個（#210，rpi-lite-demo dev 的 broadcom 廠商層級）。回覆 sca-center-c3：每種專案自動產生 SBOM 的 CI 現況（GitLab 範本沒在內部跑過；Windows 映像不在範圍）與 orin-nano-demo v39.2.0-demo1 SBOM 的差異（檔案層級 96.6%、模組版本 UNKNOWN 1476／1536、模組無依賴、沒有 UEFI／OP-TEE／TF-A 元件）。更正：AMI-SA 規則實際有開「建議受影響」Issue（#151、#152），firmware/README 寫「一律 NOT_ASSESSED」可能過時，恢復後請 C2 核對。
- 2026-12-03（暫停中）：本機探索 x86 BIOS／vBIOS 成品分析（公開下載樣本，結果只在本機、未進 repo，使用者決定先不放）：EFI 標準壓縮解壓（探索用）、全模組清單、FwHunt（CC0 規則＋GPL 掃描器，本機 venv）試掃 PixieFail 規則；已回報 sca-center。
<!-- END C0 -->

<!-- BEGIN C1 -->
## C1 流程核心（WP1＋WP6）

> **D-045：C1 已在第二台電腦重開（2026-11-13，WSL2）。** worktree `$AGENT_TMP/dumpling-wt-c1-m2`（wp1/m2），暫存 `$AGENT_TMP/dumpling-tmp-c1/`。代理上限照 D-048（每對話 3 個：2 寫程式＋1 驗證；整台 10 個；負載 >12 或可用記憶體 <4 GB 不開）。
> 第二台的 `python3` 是 3.14、沒有 pytest：本機測試用 uv 建的 venv `$AGENT_TMP/dumpling-tmp-c1/venv/bin/python`（3.12＋pytest、pyyaml；已建）。`tools/cra` 的 test_kernel_modules 有 3 個在本機失敗（沒有 zstd 解碼器，改動前就失敗，CI 綠燈）。完整測試交給 CI。

- 目前在做：**⏸ 暫停（使用者決定，2026-11-17：這禮拜 dumpling 暫停開發，資源移到 sca-center；等 C0 通知再恢復）**。**停在：T-06 PR-2**，分支 wp1/t06-pr2（b2bc190，已推送，**沒開 PR**）。已完成：jetson/scan.sh、_shared/scan-disk.sh 改用 grype_db_mode；pipeline/lib/data_sources.py → scan.json／notes.md／release-meta.json 的 data_sources；驗證代理的必修與建議都修了（docker events 只認 pull、pipeline-scan 列要 OK／ATTENTION、位址解析不出來算 FAIL、日期白名單、grype-db 要 meta.json 證明真的 import）；offline-check 標出每個對外連線是哪個程式；第 2 層 workflow 已在 main（#208，c530c97）。**精靈同步的準備已 commit（dab3df8，照上游 PR head c684b27 寫）**：grype_db_update_mode、上游兩個測試、dumpling 的 test_wizard_grype_db_update.py（已登記 PROVENANCE）。**恢復後的下一步**：(1) 對照 sca-center main 的 **31fd8f0**（#245 合併版，含 README）確認 cra-scan.py 與 README 的同步一致，PROVENANCE 的 cra-scan.py／README／test_wizard_plan.py 列記「25fa89a、31fd8f0」（同步，不是 dumpling 自己修）；(2) build artifact（run 44069319204）11-18 11:30Z 過期 → **要重新編譯 Jetson 一次**（release.yml stop_after=build，或 dev 流程）再用新的 run id 觸發 offline-scan（--ref wp1/t06-pr2）；(3) 判定 block on／off：REJECT、connect 摘要（含程式名稱）、docker pull 事件、.result source、標準答案；兩次 jcmp 逐列比；報告包／release-meta／notes／status.tsv／meta.json 掃絕對路徑與 runner 路徑（#200／#202 標準，客戶版 0 處；內部存檔/scan-status.tsv 預期有 grype db import 的路徑，上游）；(4) Grype 以外的對外連線已查出是上游沙箱自我檢查（見下面 44097431503），等 C0／上游決定處理方式；(5) 開 PR-2、驗證、合併。斷網實跑紀錄：44087669307（artifact 檔名含冒號 → 改 tar）、44088390117（bcd470a，精靈寫死 online：兩邊 FAIL，封鎖有效、REJECT 30、標準答案 24 項 OK×2、os 列 3188／3699 不同因 Grype DB 不同）、44097431503（2661d1a，診斷，兩邊 FAIL、block on REJECT 30）：**對外連線的程式已查出**——Cloudflare 104.20.39.210／172.66.171.139（含 IPv6）＝`grype db update`（精靈寫死 online，31fd8f0 同步後應消失）；Fastly 151.101.x.223:443 與 169.254.169.254:80×12＝`curl`，來自上游 **tools/e2e/sandbox.sh:186、190、192 的沙箱自我檢查**（故意連 https://pypi.org 與雲端 metadata／Azure IMDS 來證明沙箱沒網路，不是下載資料）→ 照 D-071 回報 C0：恢復後要決定斷網驗收怎麼看這個探測（上游加關閉開關或改判定只在沙箱內），名稱查詢 15～19 次大多是 grype db update；另有少數連線程式記成（不明）：offline-check 的 clone 追蹤還有漏，恢復後補。其餘排程不變（暫停前的紀錄）：第二階段：172 個 K1 無法判斷只在 detail（待確認事項或 ATTENTION，動標準答案前先問 C0）；#138 驗證建議：md5sums 裡 boot/config 重複且 md5 不同 → 擁有者不確定走 GAP、boot-config 測試補「標頭版本≠檔名但 md5 相符」、headers 有 .config 沒 Makefile 時 limitations 記一句、x86 只讀 /boot/Image 不讀 vmlinuz。 **M9 N2 書面設計（已完成，實作排第二階段）**（C0 交辦：dumpling:origin-layer、跨工具去重、CycloneDX 1.4／1.6 → 1.7 對齊、報告依來源層分節、declared 元件；上游程式照 D-071 只列要改處）：設計稿 C0 已審並決定 12 項（記在設計稿第 11 節：雜訊 qualifier 才去掉、加 unknown、原值存 dumpling:origin-layer-input、jsonschema 同版本、Q9 混合〔dumpling 的 pipeline／_shared 照 B 做，報告先 B1 只加新文件；上游 cra_report／customer_sbom／4830 陷阱等 C0 問 sca-center〕）；實作屬第二階段 M9，排在 T-06 PR-2 之後，16 項待確認實作前逐項確認；**D-072**：屬性改用中性命名空間 inventory:（origin-layer、declared、declared-basis、origin-layer-input），報告分節由上游乾淨版本提供、dumpling 只做合併／去重／升 1.7＋暫時的 B1 文件，4830 陷阱由上游修（已記在設計稿第 12 節）。 「換乾淨版本時要改」與第一階段收尾清單見下。 第一階段收尾清單：在當時的 main 重打 Jetson 正式 tag 驗收（依序：先 v39.2.0、等 Release 建好再 v39.2.1，S4 才讀得到前一版）；同時清掉兩個 orin-nano-demo/v39.2.x-demo1 草稿 Release（M7d-1 驗收在 f20737f 留下的，D-069 先保留）。release.yml 的 403 診斷（C4 設計、C1 審過）：C0 決定先不改，只記錄 run 44040129677 的狀況，等第二次樣本再決定。**換乾淨版本時要改**：(1) previous_release.py 先讀報告 zip 裡的機器可讀目錄（manifest）；沒有目錄時，只有結構符合已知舊格式（有 `報告/` 這層、沒有 VEX）才記「僅供參考」NOT_RUN，結構認不得記 GAP（否則新版改路徑後，所有前一版都會被靜靜當成舊格式；C3 發現、C0 交辦），新舊格式都要測試；(2) collect.py 寫死的 zip 路徑同樣改讀目錄（sca-center 確認：vulnerability-rows.json、summary.json、交給PM/VEX/vex.cdx.json、交給PM/SBOM/sbom.cdx.json 四個路徑不變，只改 Excel 檔名與客戶資料包資料夾名；manifest.json 會先加在 zip 根目錄，風險變小但仍改成先讀 manifest）；(4)（C0 11-17）上游 #244 之後閘門的 open_affected 多 blocking、mitigated、mitigated_undocumented：scan-summary 每一層加這三個計數，直接取閘門輸出、拿不到寫 null 不寫 0，和 C3 的儀表板同一批合併；(3)「已緩解」之後是 exploitable＋workaround_available、不再是 not_affected：D-035 排除依據中 protected_by_mitigating_control 的部分到時候用不到，屆時清理。審 C4 的 #199（T-14）：**已在 PR 留言同意合併（head 40acba6，CI 三項綠；C4 的 Jetson 兩版草稿 run 44069302697／44069319204 與 C1 基準比對沒有 T-14 造成的差異，只有 Image 與 6 個樹外 .ko 雜湊〔build 非逐位元組可重現〕、Grype DB 資料時間不同）**；草稿 448395711／448383122 已同意 C4 刪除（附件留在 dumpling-tmp-c1/draft-sbomname）。**#199 已合併（ca74b86），jetson/scan.sh 與 _shared/scan-disk.sh 在 C1 手上** → **T-06 PR-2 進行中**：wp1/t06-pr2（5971008，還沒開 PR）。C1 驗證代理的必修：(1) **tools/wizard/cra-scan.py:1363 寫死 GRYPE_DB_UPDATE="online"，內部模式照樣 grype db update → 等 C0 決定（建議在地行為修改＋PROVENANCE＋轉 sca-center）**；(2) test_fields 已修；(3) docker events 只認 pull 已修；建議項（日期白名單、位址解析不出來算 FAIL、scan 列要 OK／ATTENTION）已修。第 2 層：44087669307 artifact 不收含冒號檔名 → 改 tar；44088390117（bcd470a）在跑，當反向對照（應抓到 grype db update）。第 2 層 workflow 已拆成小 PR **#208（已合併 c530c97）**（C0 選 A：GitHub 只能觸發 main 上已有的 workflow_dispatch；權限 contents: read＋actions: read；封鎖改用 cgroup 比對，owner 比對會切斷 runner 和 GitHub 的連線），#208 合併後用 --ref wp1/t06-pr2 觸發，沿用 run 44069319204 的 build artifact（11-18 11:30Z 過期）；跑完照 #200／#202 標準掃 runner 路徑（內部模式 grype db import 的路徑可能進 status.tsv，上游）（原計畫：照 t06-pr2-design.md 與 C0 三項決定：release-meta 機器可讀資料來源＋notes.md 一行、第 2 層斷網 workflow〔只 workflow_dispatch、hosted ubuntu-24.04、contents: read、不用 secret〕、govulncheck 已在仍會連外清單）；M9 N2 實作排第二階段
- M7f 待辦（C1 記錄，獨立一行，改「目前在做」時不要動）：(1) 草稿與正式 Release 的命名與 concurrency 分開（同 tag 的手動觸發與 tag push 同一 concurrency group，會互相排隊；已有正式 Release 的 tag 再建草稿——**實測（#98 驗收 run 43547239404／43547241948，2026-11-14）GitHub 接受，草稿建得起來、正式 Release 不受影響**）；(2) report_diff.py 的 7 處資料日期（A-tools、D-dt-project、C-grype-db Built=、D-ubuntu-*、D-dt-data-sources、C-euvd、C-mirror-freshness finished=）改讀結構化欄位（報告包沒有 meta.json，要先決定放哪）；(3) **正式 Release 的可靠性：kcve 快取沒有任何一份在 main 上（全在功能分支），tag run 讀不到 → git.kernel.org 斷就 FAIL、沒有 48 小時頂替**——修法看 C3 查 watch-round 在 main 上的排程結果再定；(4) 快取用量 9.19／10 GB，wp1/m2-spike 的 m2spike-* 6 份約 7.5 GB 可刪（C0 問使用者，同意後 C1 刪）；(5) **→ #165 已合併（ca6b872）** c1-tools 的 test_report_diff 比對 xlsx 時 zip 時間戳跨秒差 1 秒而間歇失敗（C2 回報）**（C0 11-15：已擋好幾次 PR，例如 #148 的 test_package_hook_and_default_unchanged；排在 M7d-1 合併之後優先做，不等第二階段）**——比對時忽略 zip 時間戳，或產生時固定 date_time（SOURCE_DATE_EPOCH）；(6) #92 驗證建議 2（kernel-boot 測試比對原始碼字串）、3（source_pin／source_identity 目前沒有讀者）；(8) DT 人工判定的 analysis details 加一行固定格式的依據標記（D-057 Q6，評估）；(9) **涵蓋缺口：正式 release 流程沒有任何示範專案會產出客戶資料包**（supplier_package 只在 role=supplier；orin-nano-demo 是 manufacturer），評估讓某個示範專案（例如 C4 的平台之一）設 supplier 或 both（C0，M7c-1b；現在不動）；(7) #98 驗證建議 4（kernel-boot.json 壞掉時是 GAP 卻沒列入待人審）、6（end_date 2031-13 的訊息）、7（flash_package.py:1447 的最小設定寫死 Flash package）；(10) #105 驗證建議（C0）：1 閘門 reasons 的措辭（vex_export.py:2483、2516、2524）之後要改時，基準檔 tests/data/vex_gate_before_a4.json 要一起更新；2 dt_writeback 的 D-dt-vex-build 說明句帶上略過（NOT_ASSESSED）的條數；3 沒判定的重複列被丟掉的數量寫進 summary.json（vex_export.py:2689）；4 vexconv 檔頭說明補 NOT_ASSESSED 的雙向對應；(11) #107 審閱建議（C0）：1 內部版 components 若有巢狀元件（parent 底下的 components），customer_cdx 只看最上層、參照會解不到（目前內部版是平的）；2 purl 的 qualifier（例如 repository_url）要確認不會帶出內部網址——LOCAL_PATH、INTERNAL_WORDS 擋得到本機路徑，擋不到內部主機名；(12) #109 驗證建議（C0 同意排 M7f）：**B4 優先**（位置是人填的文字）：cra_report.cell() 不處理位置裡原有的 `\`，`a\|` 在某些 markdown 渲染器可能切開表格；B1 DT 與帶依據的 annotation 並存時 annotation 被算成已使用卻沒有提示（reasons 點名先移除 DT 的分析）；B5 on-device 拒收尾端斜線；B6 基準 vex_gate_before_d035 補 inherit_deb_python／deb_python_rules 情境（要用改前程式碼重產）；(13) #109 C0 驗證建議：1 位置拒收 `;` 維持（C0 補 D-057）；3 customer_cdx 只採用位置合格的依據組（和客戶版 OpenVEX 一致）；4 exploited_grype.annotation_assessment 與風險評估的 accepted 計數仍把沒有類型的 not_affected 當成已處理，評估是否納入 D-035；(14)（C0，2026-11-15）OpenChain CRA Compliance 檢核表 1.0（github.com/OpenChain-Project/CRA-Compliance，CC-BY-4.0）第 3、4 節共 92 項對照報告包：列出有涵蓋、沒涵蓋、工具做不到的人工證據；(15)（C0，2026-11-15）用 sbom-tools（github.com/sbom-tool/sbom-tools，MIT，Rust）在本機對 Jetson v39.2.0／v39.2.1 的 SBOM 做 diff 與品質檢查，和 report_diff、SBOM 品質結果比對出入；只當驗證對照工具、不進正式流程（要進流程得固定版本與雜湊，使用者決定）；參考它跨版本追蹤 VEX 狀態變化的做法；(16)（C0，M7d Q3）CRA/Config/kernel-modules.json 改成多顆核心的格式（/2），讓 K2 可以用在每一顆；(17) test_sca_scan_no_license_libs 偶發失敗：**已修，PR #131**（金鑰 k1 撞到 mktemp 亂數後綴，meta.json 被秘密掃描刪掉）；(18) tiers 固定 6 個 key：PR #137；(19)（C0，#127 驗證建議）layers 的 own_software.matched_components 沒算 own-software-source（AI NAS 顯示 1，實際歸 bsp 1692）：改名、補欄位或 LAYERS.md 註明；(20) 補測試：deb purl 加 dumpling:origin=source 時歸 bsp；(21)（C0）pilot.env 金鑰太短（例如 "x"）時 leakscan 會刪掉含那段字串的正常輸出：金鑰短於 16 位元組時 scan 開頭警告（F-secret-scan 刪檔時 status 已列出被刪的檔名，sca-scan secret_scan）；(22)（C0 轉驗證代理，M7d-5）risk-assessment.md 有內部決議編號「D-035」（vex_export.py 的 Evidence for exclusions 小節、cra_report 的閘門理由），（C0：內部存檔，不交外部，M7f 處理）；(23) linux-base-* 套件不算核心套件，同一批核心 CVE 在 Raspberry Pi 的 4 個 linux-base 上照樣各列一次（4×290），#19 原本也要去重：C0——linux-base 本身不是核心，比較像誤配，可能根本不該對它比對（不是去重），另外想清楚；M7d-1 PR 說明寫明不在範圍；(24)（M7d-1 驗證建議）多顆核心時 confirm_items 的 kernel:build-record 讀不存在的 scan/kernel-config.json（只是雜訊）、cra_report 的 kernel_config_files／kernel_cna_rows 讀不到 scan/kernels/*、kernel_judged_text 的 `|` 與反引號沒跳脫；(25)（C0 11-15）ATTENTION 說明把 runner 暫存路徑（/home/runner/work/_temp/…）寫進 release-meta.json 的 attention：改成相對於輸出資料夾的路徑或只寫檔名；(26)（M7d-1 併 main 時發現，屬 M7d-2）kernel_cna_rows 遇到逐顆判定的合併文件（component 是空的）不產生 CNA 候選列：M7d-2 要逐顆產生
- 分支與 commit：
  - **`wp1/m2`＝1e18ed9**（已推，**已合併為 main cc7d101**，內容相同）：M2 整合分支；1e18ed9 併入 main c0a54eb（C2 #39，沒有衝突；本機 tools pytest 3607 通過）。877ffbc 改 docs/JETSON.md 10b；852b6d3 修第三輪驗證的應修（見下）；078710d：scan-flash-package.sh 的 UEFI／OP-TEE Grype 比對移到 sca-scan 之後（原本排在前面，CI 全新機器還沒有資料庫 → 完整報告 tee Grype 一定 NOT_RUN、Mbed TLS 0 列，-bsp＋-os 與完整報告列數對不上；新測試 test_bundled_grype_order.py，舊順序 NOT_RUN）；c08de27（C0 審查）：import 失敗沒走到比對時 B-uefi-grype／B-tee-grype 照樣記 NOT_RUN（D-043），tests 43429786314。只改失敗路徑，078710d 的 release draft 照樣用來驗收
  - `wp1/m2-pr-draft`＝d3efdc8（已推，**不合併**）：PR 說明草稿與 `m2table.py`；開完 PR 後刪掉
  - 其他 M2 子分支都已併入或不合併，不用再動
- 開出去的代理：無
  - PR #42 驗證（Sonnet、high）：**完成，通過**
  - 第四輪獨立驗證（Sonnet、high）：**完成，通過**（應修 0、建議 6），已貼 #40 留言（報告 `$AGENT_TMP/dumpling-tmp-c1/verify4/report.md`）。建議 1（bsp_na 沒看 os_responsibility）、2（完整掃描成功路徑沒有順序測試）、5（NOT_RUN 說明）提議合併後開小 PR；3、4、6 排 M7；等 C0 決定
  - 第三輪獨立驗證（Sonnet、high）：**完成**，結論「驗證：不通過」，報告 `$AGENT_TMP/dumpling-tmp-c1/verify3/report.md`（開 PR 時貼成留言）。應修 1：-os 報告混入 bsp 的 OP-TEE Mbed TLS 11 列（另外我查到 -os 產品 SBOM 也有刷機包韌體 441 個 bsp 元件）→ 852b6d3：分層 SBOM 沒有 bsp／unknown 元件時，刷機包韌體、UEFI／OP-TEE 內建函式庫不適用（`layers.bsp_inputs_not_applicable`）；建議已處理：Release 說明成品上游比對不印 JSON、PLATFORM-INTERFACE 補 kernel_not_distro 不以 - 開頭；其餘建議（kernelcheck 上標數字 epoch 會 FAIL、完整報告 P1 沒範圍說明、步驟表沒有 pipeline-scan、標準答案沒固定 -os 核心階段）排 M7 或寫進 PR 說明
- 驗收 run（f11bfdb）：release v39.2.0-demo1 **43399785656 綠**、v39.2.1-demo1 **43399800268 綠**、tests **43399813005 綠**；877ffbc 的 tests 43412769902 綠。
- 852b6d3 的驗收 run：43416140192、43416151433、43416163311 **都綠**。draft 核對：-os 沒有 bsp 列（3780／3582 列全是 os）、-os 產品 SBOM 全是 os 元件（87518／88263；唯一含 flash 字樣的是 Ubuntu 的 libflashrom1）、`bsp_inputs_not_applicable.skipped`＝tee-source、flash-firmware；-bsp 照舊有 Mbed TLS 11 列與刷機包韌體 436／438 個元件；-os 的 Mbed TLS 只剩 Ubuntu deb（libmbedcrypto7t64 34、mbedtls 3）。**完整報告 tee Grype 兩輪都是 NOT_RUN（資料庫不可用）→ 078710d**
- **新一輪驗收 run（078710d，重新編譯）**：release v39.2.0-demo1 **43429199382**、v39.2.1-demo1 **43429215851**、tests **43429232513****都綠**（tests 43429232513 被 c08de27 的 tests 取消；c08de27 tests 43429786314 綠）。draft6 核對：標準答案兩版 24 項、pipeline_result 兩版 OK、完整報告 tee Grype OK＋Mbed TLS 11 列（10360／10167）、-os 只有 os、-bsp 有 Mbed TLS 與刷機包韌體；-bsp＋-os 比完整多 1 列（CVE-2025-66034 fonttools：完整報告把 deb 與內含的 PyPI 併成一列，分層兩邊各算，排 M7，PR 已知限制）
- draft 檢查結果（下一步 1，已完成）：
  - 兩份各 20 個附件；`check-expected.py` 兩版 24 項都符合；build_record_status、kernel_boot OK；上游被修改的檔案 v39.2.1＝1、v39.2.0＝0
  - release-meta：report_status／release_gate 都 GAP（NVD 沒開）；pipeline_result v39.2.1＝OK、**v39.2.0＝ATTENTION**：那次 git.kernel.org 連不上，kernel-cve 鏡像沿用 3 小時前的快取（設計中的退回，步驟表與 C-kernel-cve-mirror 都照實標 ATTENTION，scan 標準答案仍通過）→ 不重跑，PR 說明註明
  - -os 的 C-kernel-cve-list／config／module-map 是 NOT_RUN「不適用…核心在 orin-nano-demo-bsp 報告判定」；-bsp 的 C-kernel-coverage OK；own_software GAP；三份報告 documents.user-information 都是 GAP
  - bsp p1_rows 10（同上一輪）、accepted 2990（同上一輪）：**accepted 全部來自核心設定檢查（VEX source kconfig、code_not_present），不是 R1～R5**——R1～R5 只設 exploitable／in_triage；f11bfdb 的 commit 訊息與 JETSON.md 10b 原文說錯了，877ffbc 已更正文件。標準答案不用重訂
  - 兩版差異：bsp +11／−0 列（pip、setuptools、wheel）、os +37／−235（mysql、webkit2gtk、vim 等升版修掉）、tier 沒變
- 本機背景工作：無
- **下一步（照順序）**：
  1. M7d 設計（D-036 逐顆核心判定與合併＋D-044 (2) 上游 CNA 合併＋D-038 文字＋adapter-gaps #7 #16 #19 #22 #23）：盤點範圍、寫設計與拆法 → 傳 C0 → 同意後才開寫程式代理（sonnet／high），要跑 Jetson 驗收並確認標準答案。
  2. M7e（D-039 第 2、3 層，從 sca-center 同步）。
  3. M7f 並行：待辦 (1)–(15)，(12) 的 B4（cell() 的 `\` 跳脫）排前面，(14)(15) 排最後。
  沒有卡住的事；待使用者的事見「目前在做」那一行。
- 舊的下一步（M2／M7a 時期，大多已完成，保留紀錄）：
  1. ~~正式 tag（D-052）~~ **已完成**（C0 依使用者指示推送，0be7bc2；核對通過）。原文：從最新 main（9f11a90 或更新，推之前 C0 再確認 SHA）打輕量 tag `orin-nano-demo/v39.2.0-demo1`、`orin-nano-demo/v39.2.1-demo1`——C1 推送被權限機制擋下，等使用者自己推或放行。推了之後：release run 綠 → 用 `$AGENT_TMP/dumpling-tmp-c1/draft6/` 核對正式 Release（附件數、標準答案 24 項、各層列數）→ 回報 C0 → 刪 `wp1/m2-pr-draft`
  2. **M7a #58 已合併（main b56cff4）**。子分支 worktree（m7a-fields、m7a-report）已移除；**刪除分支 wp1/m7a-fields、wp1/m7a-report（本機與遠端）被權限機制擋下，等使用者處理**
     之後：M7a2（C2 validate_table，介面已確認，見對外介面約定）→ **M7b（第一項，C0 指定）：「版本＝tag」加和 tag 無關的獨立來源**——現在 tag 同時餵精靈 --version 與 collect 的核對，tag 打錯或掃錯版本抓不到（C0 驗證實測 tag v2.1、實際掃 v2.0 → OK）；用 Jetson 掃描讀到的 BSP 版本字串（nv_tegra_release 等）／sources.yml 的版本段落／刷機包檔名，定義和 tag 的對應規則（例 v39.2.1-demo1 ↔ BSP 39.2.1），對不上 FAIL → M7b → M7c → M7d（含 adapter-gaps #7）→ M7e（同步 sca-center #221）；M7f 從 M7b 後平行（A2 要列新增 permissions 與固定 SHA 的 action）。M7c–e 若要改 Jetson 標準答案，先跟 C0 說明原因與數字
  3. 移除 worktree：scannr、followup 已移除；`dumpling-wt-c1-m2` 留到 tag 核對完
- 驗證（這輪之前）：
  - 第一輪（7dd351c）：5／6 PASS、第 6 項附缺口；應修 3 項（間歇性測試、scan.platform_arg／rootfs 沒人讀、文件兩處）都已修，建議 6、9、10 已修，其餘寫進 `docs/JETSON.md` 第 7 節已知限制
  - 第二輪（be36327）：8／9 PASS、1 項 FAIL（小）；應修 2 項（-bsp 指向自己、沒有 scan 區塊時沒檢查 platform_arg）與建議 3–8 都在 61d7c6f 修了；draft 沒驗到（run 當時沒跑完）
- 凍結例外（D-036 之後吸收進 M2 的契約修改，PR 說明 `mid.md` 有表）：scan.tools；kernel-cve 鏡像 cache 與退回；kernel-versions.json schema /2 與 Release 附件；platform_params.kernel_upstream_version；release-meta 的 report_status／release_gate／reports／kernel_versions（result 改名 pipeline_result）；scan_plan 用 0x1F 分隔與 collect 同後綴取後面那次；
  分層報告的核心不適用（`--kernel-in-other-report`，只給 -os）與核心不在發行版序列上的防護（kernelcheck 四條 OR 規則、`tools/pilot/lib/data/distro-kernel-sources.json`、`platform_params.kernel_not_distro`／platform.yml `scan.kernel_not_distro`；D-044）；沒宣告自有軟體 → B-own-software GAP（`sbom.own_software_none_reason`；scan.json `own_software`）；scan.json p1_rows 依 layer_todo；scan.platform_arg 傳到工具（`DUMPLING_SCAN_PLATFORM_ARG`）；
  orin-nano-demo 的 config.json 只留必填、vex-rules.json 只留 K1／K2／U1（C0 決定）
- M7 待辦（M2 合併後；判斷邏輯一起驗證）：D-035 排除依據類型；D-036 逐顆核心判定與合併；D-038 出貨的 /boot/config-* 優先（C4 缺口 23）；D-039 核心可利用性三層判斷（從 sca-center 同步，PROVENANCE 更新來源 commit）與精靈以掃描版本覆寫 version／identification；
  D-044 真正的修法：上游版本對核心 CNA、cra_report `kernel_cna_rows` 補 Grype 沒有的 CVE、「核心覆蓋 OK」的判斷條件（C4 缺口 22）；new-project.sh 不帶範本值（config.json、vex-rules.json；同 D-033 的文件骨架）；C4 缺口 7（OMV 原始碼相依依 dumpling:origin=source 歸層）、20（x86 映像的分割區訊息）；sbx-stubs 測試殘留；PR #40 第四輪驗證建議 3（-os sbom.md 的開機韌體一節仍寫 OP-TEE 已掃）、4（略過清單也列在風險評估 Layers 一節）、6（Release 附件說明寫明附件 SBOM 與報告包內 SBOM 的差別；標準答案加「-os 只有 os 層」）；-bsp＋-os 比完整多的 Python deb／PyPI 合併列（fonttools、pip、wheel）；C0 驗證建議 2–8（見下一步 3）；#50 排出的：B-bootloader-coverage 照 D-054（wp0/docs-batch-5）——不是 OK 時進 report_status（GAP，寫明「閉源韌體以廠商公告為準」、列入待人審）、不擋 VEX 發行閘門，最終做法等 PM／法務在 M7 前與分層閘門一起確認、A-source ATTENTION（身分不符 vs 沒釘 digest 要結構化）、sca-scan meta.json 宣告欄位與刷機包層 run-params.json、C-dt-feeds／C-mirror-freshness 對說明文字的依賴；分層重跑（--rescan-from）帶上原掃描的 B-rootfs-tar-<v>、B-uefi-binary（#50 驗證建議 1）；#58 驗證：非刷機包映像的 identification 字樣、一致性檢查訊息、scan-summary 的 pipeline_status 與 notes 對齊（M7b）；#50 C0 驗證的兩項建議：-os 報告 8.7 節的警語、C-kernel-boot 只進設定警告
- M2 範圍已凍結（D-036）：之後的缺口沒擋住 C4 就排到 M7
- 對外約定（給 C4，已通知）：分層重跑只對 -os 給 `--kernel-in-other-report <專案>-bsp`（-bsp 給了 sca-scan 以 exit 64 拒絕）；scan 腳本用 `DUMPLING_SCAN_PLATFORM_ARG`；platform_arg 只能是 jetson／raspberrypi／rockchip／generic，scan.rootfs 只能是 rootfs；
  標準答案的 Jetson 驗收項目（build_record_status、kernel_boot、upstream_source.modified）只對 platform: jetson 的專案要求（6a87c15）
- 工作習慣（對話記憶不跨機器）：推上去的 commit 永久公開，內部原值連暫時都不能進 commit；推送前 `ci/public-check.sh --rev HEAD --private ~/.config/dumpling/forbidden.txt`；完整測試 `flock "$HEAVY_LOCK" env PYTHON=<有相依套件的 python> tests/run.sh`（第二台要先建 venv；venv 不要放進 PATH）；
  tools/ 的 pytest 要從 repo 根目錄給資料夾（`python -m pytest tools/cra -k …`，`tools/cra/tests/conftest.py` 設路徑；給單一檔案路徑會 import 失敗）；tests/ 底下的 unittest 用 `python3.10 tests/<檔>.py`；改 `tools/` 的檔要在 PROVENANCE 那一列補 M2 的說明（`ci/provenance-check.sh`）；
  STATUS 用 `ci/status-update.sh C1 <檔>`（timeout 給 280 秒，150 秒曾逾時）；代理：Sonnet，medium 或 high（不可信的解析與判斷用 high），寫程式與驗證分開，上限照 D-048
- M2 設計備忘：
  - C4 平台研究：`wp7/platform-samples` 的 `docs/platforms-research.md`
  - `project.yml` 要有 OS 歸屬欄位（ours／customer／upstream-vendor；D-025、D-027：由角色決定，不寫死在平台設定）
  - bsp／os 分層：平台設定裡的「套件名稱清單」決定，不看版本字尾（同 nvidia-l4t-* 做法，D-027）
  - Rockchip 分割區外的開機程式：以原始磁區為準（D-027）；assemble／scan 留掛點
  - **平台一律由 project.yml 明確給定、一路傳到 scan，不從映像格式推測；沒給就把開機程式分類標 GAP**（C4 發現 scan-flash-package.sh 對所有 raw-disk-img 固定傳 raspberrypi；P 軌修）
  - 共用下載核對：P 新增 `pipeline/lib/fetch_verify.py`（行為與簽名同 firmware_fetch.py）；M2 合併後由 C2 把 firmware_fetch.py 改成 import（C0 會通知 C2）
  - D-028：看不到內容的二進位檔要登記在 `ci/public-binary-allow.txt`（路徑＋sha256＋原因）；M2 的二進位測資盡量當場產生
  - GitHub 動態封存檔：以 commit SHA 為準，sha256 不符時 clone＋checkout 再核對或標 GAP，不自動接受新的 sha256（D-025、D-027）
  - **試驗結果（D-029，以實測為準）**：runner `/` 145 GiB，清理前可用 arm 106 GiB、x64 86 GiB（不用清理）；`public_sources.tbz2` 沒有 NVIDIA 公布的整包雜湊——整包 SHA-256 寫「首次下載記錄（TOFU）」，元件 SHA-1 對 NVIDIA `public_sources_sha.txt`；核心建置不可重現——建置紀錄與刷機包的核心要同一次編譯
  - J 的 job 拆法：build（arm，約 40 分鐘）→ artifact（BuildRecord 約 169 MB＋交付與紀錄約 152 MB，compression 0、retention 1 天）→ scan（arm，重新下載 BSP／rootfs 約 32 秒，比 cache 快）→ release（只有它 contents: write）
  - **SBOM 存放（D-029）**：不提交 `sboms/`，Release 是正式來源；附件 `sbom-<專案>-<版本>.cdx.json`＋`release-meta.json`（project、version、tag、status、platform、os_responsibility、commit、built_at、workflow_run）；開發版發到滾動 pre-release `dev/<專案>`（只在 main 或 dev/** 發佈）
  - 新 workflow 不在預設分支時 `gh workflow run <檔名>` 回 404：先用一次 push 觸發登錄，之後改回（PR 裡不留 push 觸發）
- 對外介面約定（改之前先通知對方）：
  - **M7a2 給 C2（2026-11-14 與 C2 確認，未實作）**：`tools/pilot/lib/nvidia_bulletins.py` 的 `validate_table`／`InputError` 正式支援 C2 的 vBIOS 欄位——版本 5 段各 2 位十六進位（大小寫都收，界線可只寫 1–5 段，只比界線有的段；補段時受影響上界補 FF、其他補 00；格式不對＝None→NOT_ASSESSED，不當 0）、`pci_vendor`（4 位小寫十六進位，"10de"）、`pci_devices`（非空清單）、選用的 subsystem_vendor_id／subsystem_id（沒給不比、有給要相等）、表頂層 `mirror` {commit 40 位小寫 hex, commit_date YYYY-MM-DD, fetched_utc ISO 8601 帶時區}；`reviewed_until`＝審核者看過的最新公告日期（C2 同意；鏡像時間點用 mirror.commit_date；新公告有沒有審由 pending_bulletins 判斷）；mirror 缺漏 → GAP，不丟 InputError（C2 相容）。目前表的 reviewed_until 是 null（5674 待負責人確認）。C2 呼叫端 `tools/cra/nvidia_vbios_advisory.py`（wp3/nvidia-vbios-advisory），契約測試用合成表
  - C2 依賴 `tools/cra/uefi_image.py` 的內部名稱：`Scan`（子類別覆寫 `scan_bytes(data, module)` 接 GOP／VBT／legacy VBIOS）、`parse_fvs(data, sc, depth)`、`Stop`、`MAX_*` 常數（C2 有契約測試）
  - C2 依賴 `tools/pilot/lib/nvidia-bulletins-gpu-firmware.json`（路徑與檔名；`wp1/m2` fdabd22 新增的空表，M2 合併後生效；C2 在檔不存在時印 GAP）
  - C2 依賴臨時 DT 介面：`pipeline/dt-ephemeral.sh up|wait|env|down`、`tools/pilot/sca-scan --sbom`、`pipeline/scan-status-check.py`（預設 11 個必要階段）、`pipeline/dt-verify.py verify`
- 卡住／等決定：
  - （已定，D-030）unknown 保守算 BSP 待辦，J 校正時先用 Syft locations 套路徑規則，報告附「為什麼判斷不了」；NVIDIA 為平台提供的套件都算 bsp——J 依公開 BSP 的 apt 來源補 Jetson 的 bsp 名稱清單；VEX 發行閘門不分層（列入 C0 給 PM／法務的待決定清單）；DT 維持兩個平行專案（parent／child 留到 GitLab 階段，C3 的 GITLAB-PORT 待辦）；host-tool 不上傳 DT，報告那節加「隨 BSP 提供給客戶，在客戶主機上執行，不在產品上執行」
  - 等使用者（C0 轉問）：M1 PR 內歷史 WIP commit 含內部 CI 執行編號等（禁用字 0 命中）——選項只有接受或刪 repo 重建
  - （已定）public-check 反向規則：D-028（C0 做）；上游部署預設路徑保留；alert_mail.py 留給 C3
<!-- END C1 -->

<!-- BEGIN C2 -->
## C2 韌體（WP3＋WP4）

> **目前（2026-11-17）**：**dumpling 開發這週暫停**（使用者決定，C0 通知），等 C0 通知再恢復。C2 沒有進行中的工作：沒有開著的 PR、worktree、代理或背景程序，本機沒有未推的改動。第一階段的 C2 工作已全部完成（T-04 #207 已合併）。#130 已合併（20ba05e）。T-04 要等 C4 的 T-14（C0：T-04 的設計準備也等 T-14 的設計出來再做），其他 C2 項目照 D-063 凍結到第二階段。
> - **T-04：PR #207（wp3/fw-dt-session，c58fce4）已開**。C0 同意設計：DT_WAIT_RC_FILE 和 dt_end 的 down 失敗 WARNING 都放在這個 PR 裡改 dt-session.sh，由 C4 審。新增 pipeline/firmware-dt-session.sh；firmware.yml 的 up／wait／env／上傳合成一步，down 改成 dt_end（always）。沒設 DUMPLING_DT_MODE 時的呼叫序列由測試逐字鎖住；resident 在 GitHub 上 FAIL（含 DUMPLING_DT_TEST_RESIDENT 的情境）。本機 test_firmware*.py 519 項、test_wp7*.py 154 項 OK；13 個 mutation 有 12 個被抓到（剩下那個是等價的）。workflow_dispatch run 44084096336：firmware-release 是 skipped；dt-wait.rc 是 0，FIRMWARE-DT 40 行和 #204 的 run 44069264233 逐字相同（PR 留言）。PR 的 CI 全綠，C4 審過 dt-session.sh 的部分，回覆 OK。獨立驗證通過，C0 已合併（a8e7e99），worktree 已移除。**T-04 完成，第一階段的 C2 工作全部做完。** C4 的 #206 之後由 C4 merge main。等 C0 通知第一階段收尾或第二階段的排程。
> - **PR #204（wp3/fw-release-body，C0 指派）**：`pipeline/firmware-release-publish.sh` 建 Release 前先跑 `python3 -I pipeline/release-body.py`（#201），改寫過的暫存檔才交給 `--notes-file`；改寫失敗、沒產生檔或空白 → FAIL，不呼叫任何 GitHub API。PublishScript 新增 3 項測試；本機 test_firmware*.py 499 項 OK，3 個 mutation 都抓得到；shellcheck 沒有警告。CI 通過，C0 已合併（67e209f），worktree 已移除。第一階段只剩 T-04，等 C4 的 T-14（#199）合併後 C0 通知開工。
> - **DT 失敗路徑已在真的 Actions 上驗過**：測試分支 `wp3/test-dt-fail`（629fe1a，從 main 20ba05e）只改 `pipeline/dt-ephemeral.sh` 的 DT 位址為連不到的埠；沒有推 tag，也沒有改 repo 變數或 secret。workflow_dispatch run 44009322155 的結果：
>   - firmware-dt 是 failure，在「臨時 DT：up」失敗（API 600 秒內沒有回應），down 照跑。
>   - firmware-release-check 照跑，是 success：meta 的 dt 是 `{"status": "GAP", "result": "FAIL", "reason": "DT 上傳沒有完成；Release 的內容與 DT 的結果無關"}`；collect-check OK；6 個 bios 樣本 rematch 的 changed 都是 0；public-check OK。
>   - firmware-release 是 skipped（firmware.yml:402 的 if 要求 push＋tag）。沒有建 Release 或草稿，現有的兩個草稿是 orin-nano-demo 11-13 建的，和這次無關。
>   - 測試分支（遠端與本機）和 worktree 已刪除。
> - **M9 N5（AI NAS 韌體層，D-068／PR #177）的書面輸入已交 C4，副本 C0**（全文 `$AGENT_TMP/dumpling-tmp-c2/m9-n5-input.md`，只有書面）：
>   - 代表樣本 `dasharo-protectli-vp46xx-v1.2.0`（備選 NUC BOX），限制寫明。
>   - 接法建議示範用 (a) firmware-demo Release 的 SBOM（sha256 取自 meta），(b) `sca-scan --sbom` 匯入供應商 SBOM 留作實際產品的介面；合併條件 5 點。
>   - EC：只有 Dasharo NS5x 筆電的公開 EC 檔（sha256 已核對，版本和供應商 SBOM 一致）；Protectli 沒有 → AI NAS 的 EC 層 GAP。
>   - C0 的決定：示範用 (a)，(b) 留作實際產品的介面；AI NAS 的 firmware 層不另開 Issue，用 `dumpling:firmware-ref` 指到 firmware-demo 的 key（C4 在 N1 和 C3 對齊）；責任分層歸 bsp（LAYERS.md 第 2 條 `type: firmware → bsp`），「代表樣本」寫進 N1 的限制；NS5x 的 EC 排第二階段。輸入檔已照這些決定更新。C4 已併進 N1 設計第 1 節。C4 問 specVersion：fw SBOM 是 CycloneDX 1.6（x86_firmware.py:2552 寫死；NS5x 供應商 SBOM 是 1.4），AI NAS 是 1.7 → C2 建議 Release 檔不改，由 N2 合併時寫 1.7 並用 1.7 schema 驗整份，欄位語意差異待 N2 核對；產生器改輸出 1.7 排第二階段。
> - **T-04 對齊（C0 轉 C4 定案的 T-14 設計）**：之後韌體上傳改呼叫 `pipeline/lib/dt-session.sh` 的 `dt_begin <PILOT_ENV>`／`dt_end`（`DUMPLING_DT_MODE=ephemeral|resident`），不另外寫 up／wait／env／down。設計草稿等 C4 的實作合併後再寫。
>
> **2026-11-15 下午**：D-063（PR #117）已定，先完成第一階段的端到端流程。
> - **韌體進每日監控（D-063 第 5 點，和 C3 一起設計，設計稿由 C3 寫，先給 C2 看，再一起送 C0 審）**：
>   - C0 已決定：(c) 獨立的韌體示範專案，不綁 ai-nas-demo；「從 Release 上的 fw-inventory.json 每天重跑比對」的入口**第一階段要做**。
>   - C2 的設計已交給 C3：
>     - 入口 `pipeline/firmware-rematch.sh`（`x86_firmware.py --rematch`）。離線，只讀 repo 當下的三張表，不碰映像，也不打廠商伺服器。
>     - 輸入先核對 sha256，有任何不對就 GAP。
>     - 每個樣本輸出 rematch.json（今天的結果、和 Release 當時的差異、三張表的識別）與新的 fw.cdx.json。
>     - 狀態照現有規則；結果和 Release 不同時列出差異，至少 ATTENTION。
>     - 沒重跑就標 NOT_RUN，不拿 Release 的結果當成今天的。
>     - Release 每個樣本附 fw.cdx.json、fw-inventory.json 與 sha256。
>     - 工作量大約 150 行程式加 150 行測試。
>   - **C3 的設計稿**（`wp2/firmware-watch-design` 的 docs/FIRMWARE-WATCH.md）C2 已看過，回了修改意見：
>     - 「不適用」是禁用字；
>     - 供應商 SBOM 沒有 inventory，所以不重跑，標 NOT_ASSESSED，不是 NOT_RUN；
>     - 逐位元組比對要排除 serialNumber 與 timestamp；
>     - rematch 入口改成 `--meta --dir`，自己也核對 sha256；
>     - Intel 微碼的候選改成一份微碼一個 Issue；
>     - NOT_RUN 由 watch-round 標，不由 rematch 產生。
>     - 也給了 firmware-meta.json 與 rematch.json（`dumpling-firmware-rematch/1`）的欄位。
>     - C3 改完就開 PR 交 C0。
>   - **設計 #122（C3 的 PR）C0 已回覆**：監控鍵＝樣本身分＋韌體版本，不含 Release 日期；規則表的 affected 一律寫「建議受影響（初步規則，待人審）」；**第一個 `firmware-demo` tag 由 C2 打**，時機是設計和實作的 PR 都合併、C3 的 dry_run would_open 給 C0 看過、C0 同意之後。
>   - **C2 的兩個 PR**（C3 已同意分工；#122 head c594ad9）：
>     - (1) **`wp3/fw-rematch`**（worktree `$AGENT_TMP/dumpling-wt-c2-rematch`，暫存 `$AGENT_TMP/dumpling-tmp-c2-rematch/`）：寫程式代理**完成 d38962f**，已併入 main（含 #119）。
>       - 新增 `pipeline/firmware-rematch.sh` 與 `tools/cra/fw_rematch.py`；`status_of` 拆成 `status_parts`，行為不變；81 個測試。
>       - 範例檔改成實際輸出，已通知 C3。
>       - key 的格式：`rule:<種類>:<sha16>:<元件識別>`、`ucode:<cpuid>/<platform>:<rev>`、`vbios:<vendor>:<device>:<sha16>`。
>       - 退出碼：0＝OK，2＝ATTENTION 或 GAP，1＝FAIL，64＝參數錯誤。
>       - 真樣本：6 份重跑後 changed 都是空的，fw.cdx.json 逐位元組相同。
>       - 本機 1331 passed；c3-watch 416 passed。CI tests 43681896973、firmware 43681898763。
>       - → **預驗**（獨立驗證代理，sonnet、high）：**不通過，應修 2 項**。
>         - (1) CI tests 43681896973 的 shellcheck SC2015 失敗，單元測試在 CI 上被跳過。
>         - (2) `markdown()` 本文有 48 條欄位路徑把 inventory 字串原樣輸出，連結、提及、HTML、標題都能注入。
>       - 預驗確認沒問題的部分：
>         - §4 全部符合，離線用 unshare 與 audit hook 確認過。
>         - 惡意輸入：fz1 共 116 例、fz2 約 3.3 萬次，都沒有例外，也沒有寫到 `--out` 以外。
>         - 舊結果不會混進今天的結果。
>         - key 穩定；changed 正確；6 份真樣本逐位元組相同；status_parts 和 main 比 1809 例，結果相同。
>         - 103 個變異裡，26 個真的存活。
>       - → 寫程式代理修正 **4ec170b**：兩項應修都修好；md 全面改用 md_esc／md_hex，並修好 firmware-bios 既有的 50 條注入路徑；rematch 加 FIELD_RULES；建議 1～7 都處理了；總表加 `rejected[]`，已通知 C3，C3 在 #134 接上。CI tests 43686528606 的 log 有 `1395 passed`、shellcheck OK，C2 自己確認過。→ 併 main 得到 **f5effd1** → **PR #135 已開**。
>       - → C0 的獨立驗證：**不通過，應修 1 項**。rematch 的輸出超過 match.py 的格式上限，7 份真樣本裡有 3 份會被判 GAP（B550M、B650M 的 reasons 超過 300 字元；NUC11 有 24 個 SA）。
>       - C0 裁定：reasons 截斷並標示（50 筆、1000 字元）；bulletins 超過 64 個就整份 GAP；兩邊的常數要一致。
>       - → C2 修好 **c48e4fa**：5 個常數 `REMATCH_MAX_*` 和 C3 的 **#143** 相同，兩邊的測試互相交叉跑過，都通過；B550M、NUC11、B650M 三份真樣本都在上限內。
>       - #143 合併後，併 main 得到 **838fa01**；C0 看過修正的 diff → **#135 已合併（main 9ef1762）**。
>     - (2) **`wp3/fw-release`**（worktree `$AGENT_TMP/dumpling-wt-c2-fwrel`，從 wp3/fw-rematch f5effd1 往上疊）：寫程式代理**完成 b38bff5**。
>       - 檔案：firmware.yml 加 `firmware-demo/*` tag 觸發；新增 `firmware-release-check` job（contents: read，三種觸發都跑）與 `firmware-release` job（只有它有 contents: write，只在 tag push 時跑；流程是建草稿 → 核對附件 → 發布，`--latest=false` → 下載後再核對）；新增 `pipeline/lib/firmware_meta.py`、`firmware_watch.py`；firmware.yml 新增 `watch: {monitored: false, why}` 欄位，兩份 vbios 宣告不監控；PR 與 dispatch 用假 tag `firmware-demo/0000.00.00`，要加 `--allow-test-tag` 才接受。
>       - 自我檢查在 CI 的 log 上：collect 的檢查 OK；6 個 bios 樣本的 changed 都是 0；public-check OK。
>       - 10 個變異都被抓到。CI tests 43688765661、firmware 43688768372 都是綠的。
>       - → **預驗**（獨立驗證代理，high）：**有條件通過**。沒有權限漏洞、沒有指令注入，失敗時不會留下半成品的正式版。
>         - 應修 1 項：建 Release 失敗時留下的草稿，會讓重跑卡住。
>         - 建議：
>           - 確認 tag 指向的 commit 在 main 上；
>           - why 的內容要消毒；
>           - 產生器的 status 判斷要嚴格；
>           - workflow 補 9 項靜態測試、產生器補 3 項測試。
>       - → 寫程式代理修正 **b57174d**、**02fd7f1**：殘留草稿的清理加 ghx 重試；dt 欄位；tag 的 commit 必須在 main 上；why 消毒；status 嚴格；補 12 項測試。
>       - → C2 修 **db1e7c1**：dt 的原因句不用禁用字，已通知 C3。
>       - CI tests 43692644840、firmware 43692647140 都綠 → **PR #140 已開**。
>       - #135 合併後併 main，得到 **6f5b065**。#135 是 squash 合併，所以有 5 個 add/add 衝突；處理方式是以 main 為底，再套用 #140 自己的差異。合併後的 diff 和 f5effd1..db1e7c1 逐行相同。
>       - C0 同意後已推送 → C0 的獨立驗證（high）**通過，應修 0** → **#140 已合併（main d095805）**。
>     - (3) **`wp3/fw-release-followup`**：處理 #140 驗證的 7 項建議，要在第一個 tag 之前完成。worktree 是 `$AGENT_TMP/dumpling-wt-c2-relfu`，暫存 `$AGENT_TMP/dumpling-tmp-c2-relfu/`（驗證報告 `verify-140.md`）。寫程式代理**完成 25f6239**（29 個變異，28 個被抓到，1 個等價；本機 495 OK；CI tests 43699443967、firmware 43699446037 都綠）→ **PR #146 已開**。C0 看過 diff（download-artifact 的 SHA 核對過，`!cancelled()` 也沒問題），CI 綠了就合併。
>       - 測試：plan 的 tag 必須整串相等；ancestor 檢查要在暫存 repo 實際執行；not_watched_why 的 ValueError 要轉成 MetaError。
>       - clean_why 也要拒絕雙向控制字元；build() 要拒絕附件撞名。
>       - 註解與文件照實寫；always() 改成 !cancelled()；download-artifact 的版本和其他 workflow 統一。
>     - **#146 已合併**（#145、#120 也已合併，main 60b07ed）。
>     - **第一個韌體 Release 已發布**：tag `firmware-demo/2026.11.15` 指向 60b07ed，打 tag 前用 rev-parse 確認過就是 origin/main 的 HEAD。
>       - run 43701569920：fetch、dt、check、release 四個 job 都是 success。
>       - Release 網址 https://github.com/evil88332115-png/dumpling/releases/tag/firmware-demo/2026.11.15 。是正式版，不是 latest。附件 14 個，sha256 都和 meta 相符，C2 在本機另外跑 collect-check 也是 OK。
>       - meta：7 個樣本（6 個 bios 都是 ATTENTION、expect OK；1 個 sbom），not_watched 2 個，dt OK，6 個 bios 樣本的 rematch changed 都是 0。
>       - 已回報 C0 和 C3。C3 的 dry_run（run 43702639211）跑完，韌體部分 C2 已核對：
>         - 規則表 6 個 Issue：7014、7033、AMI 兩則、01315、01372。01372 是 C2 給的預期清單漏了，規則結果正確（NUC BOX 的 ME 18.1.18.2724 低於 18.1.21）。
>         - Intel 微碼 6 個 Issue；changed 0；dt OK。
>         - 01372 那一列是 Core Ultra Series 1、樣本是 Arrow Lake，規則只比版本線。C0 決定：
>           - 寫進規則表筆記 → **#147 已合併**（只改文件）。
>           - **第二階段待辦**：CSME 的條件要能標示平台或世代，不符或無法判斷時加固定提示句，比照 DATACENTER_CAVEAT。
>         - 要不要打開 WATCH_REAL_ISSUES 由 C0 決定。
>       - 「DT 失敗時 check job 照跑」這次 DT 是成功的，所以還沒有在真的 Actions 上走過。
>       - C0 的決定：
>         - (a) Release 不等 firmware-dt，但 DT 的結果要記進 meta：`dt: {status: OK|GAP, result: OK|FAIL|NOT_RUN, reason}`。result 不是 OK 時 status 是 GAP，原因寫「DT 上傳沒有完成，Release 內容不受影響」。已預告 C3，等預驗結果出來後一起修。
>         - (b) tag ruleset 由 C0 轉問使用者，不擋 PR。
>       - 不打 tag、不建 Release。
>     - 用語：preliminary 寫「建議受影響（初步規則，待人審）」，confirmed 寫「建議受影響（規則已確認，待負責單位確認）」。
>   - 其他事實：SBOM 是每個樣本一份 CycloneDX 1.6；Grype 只比得到 3 份 Dasharo 樣本的 edk2 purl 與 CSME CPE；版本用 firmware_version 原值；合成 vBIOS 與 GAP 樣本不進監控，供應商 SBOM（ns5x）建議進。
> - **T-04**（韌體上傳 DT 的 GitLab 版）排在 C4 的 T-14 之後。
> - **#113 已合併（main 96ec1bc）**，驗證通過，應修 0。兩項建議 → **PR #119**（分支 `wp3/nvidia-5674-followup`，worktree `$AGENT_TMP/dumpling-wt-c2-nvfu`，head 599d760）：
>   - PROVENANCE 兩處與 firmware-dt.md 改成現況；
>   - 補「沒確認的表不報過期」的反向測試（變異會抓到）；
>   - `_parse_utc` 不收 24 時（Python 3.14 的 fromisoformat 會收；這是 C2 的檔案）。C1 的 validate_table 同樣的問題已請 C0 轉告 C1。
>   - 本機 1367 passed。C0 看過 diff，CI 綠就合併。
> - **M7f**：
>   - 調查筆記 **#115 已合併**（ETSI v0.0.12 的條款對照，共 26 項）。V0.1.1／V0.1.3 由使用者手動下載的事，排到第二階段。
>   - **PR-2（Intel FIT，CI-01／CI-07）**：寫程式代理**完成 44c6479**（`wp3/fw-integrity-fit`）。
>     - 實作：fit_table 記錄全部 FIT 項目；`integrity.items` 加上 `dumpling:integrity-*` property；`expected.integrity` 四個樣本。
>     - 真樣本：V540TU 的 KM、BPM、ACM 是 observed；Protectli、NUC BOX 是 not-found；NUC11 與 OVMF 是 GAP；status_of 和 md 不變。
>     - 依據：FIT 規格用 Intel 公開的 599500 rev 1.6 核對；`__KEYM__`／`__ACBP__` 的依據是 Slim Bootloader（BSD-2-Clause-Patent）。
>     - 測試：25 個變異都被抓到。CI tests 43680118563（c1-tools 的偶發失敗，重跑後綠）、firmware 43680120967 綠。
>     - 併 main 後是 **427d9b6**（PROVENANCE 衝突兩邊都保留），本機 1299 passed → **PR #130 已開**，已通知 C0。
>     - 照 D-063：驗證排後面，先不合併。worktree `$AGENT_TMP/dumpling-wt-c2-fit`。
>     - **2026-11-17 恢復後**：本機和遠端都是 427d9b6，沒有沒推的 commit（C0 看到的「多 2 個」是相對 origin/main 算的）。和 main ca6b872 有衝突（只有 `tests/run.d/c2-x86-firmware.sh` 的測試清單：保留 main 的 rematch 測試，再加回 test_fw_integrity.py）→ 本機合併 **249a9d8**，**還沒推**。C2 測試清單 1430 passed（3.12 venv）；firmware-expect 與 watch 688 passed；public-check OK。
>     - #170（日期測試修正）合併後，再併 main cece9be → **be50aab 已推送**（乾淨合併，只多 main 的 4 個檔）。CI dt-smoke 44003567955、firmware 44003567993、tests 44003567987 都綠（unit-tests 4918 passed、C2 清單 1430 passed）；PR 說明的 head 已改成 be50aab。已通知 C0。
>     - C0 的獨立驗證：**通過**（報告在 PR 上），合併前補 5 項 → C2 修 **bbad2aa**：integrity.statement 與 SBOM 的 integrity-basis 依狀態產生（只有 observed 才寫 structure observed）；補 C_V 位元、位址高 32 位元、bios_image() 回 None 的測試（C0 指出的兩個變異現在都會被抓到）；not-found 的證據、firmware.yml 與筆記寫明只讀一張 FIT。另照 C0 的要求，tests/test_firmware_dt.py 的暫存名稱改用 enumerate 序號。本機 1576 passed；CI tests 44007548195（4985 passed、C2 清單 1440 passed）、firmware 44007548187、dt-smoke 44007548183 都綠。C0 看過 diff → **#130 已合併（main 20ba05e）**。本機 worktree fit、rnote、cisurvey、nvfu（都已合併、沒有未提交的改動）已移除。
>   - 其他程式碼完整性的實作凍結到第二階段。
> - D-046 的實作等 C1 的發現介面。
> - 環境：這台的 `/usr/bin/python3` 變成 3.14，沒有 venv 模組，`tests/run.d/c2-x86-firmware.sh` 建不起 venv；改用既有的 3.12 venv 跑同一份清單（GitHub CI 不受影響）。要修得裝 python3.14-venv，C0 會轉問使用者；在那之前，C2 的測試都用 3.12 venv 跑同一份清單（C0 同意，記在這裡）。
> - 代理：沒有在跑的。

> **2026-11-14 下午的排序（#110 已合併，第 1 項完成）**：AMI 這條線告一段落（#106、#108 已合併，main 242c5d2）。C0 同意的接下來排序：
> 1. **規則表第二批**（`wp3/fw-advisory-rules-2`，worktree `$AGENT_TMP/dumpling-wt-c2-rules2`，暫存 `$AGENT_TMP/dumpling-tmp-c2-rules2/`）：寫程式代理（sonnet、high）**完成 38d0b74** → C2 補 **8cb6fc5**（linux-firmware 等價表釘 sha256、用詞修正、加入 D-046 設計文件）。11 筆規則，新增 INTEL-SA-01315、01209、01152，以及 01280、01372 的 15.x 條件；AMD-SB-7033 新增，7014 補 7 個資料中心微碼條件。PSP 與 FSP 都不收，因為公告沒有寫版本。樣本結果：V540TU 的 ME 18.0 變 affected（01315）；B550M、ASRock 的微碼 0x8012 變 affected，這是 Naples 的 CPUID，可能是 CPUID 層級的誤報，已寫明。2422 passed；CI 綠 → 預驗（獨立代理，sonnet、high）：**通過**（AMD 15 個條件逐值一致；linux-firmware 等價表一致；Intel 只能用同一類摘要工具讀，不算獨立核對；144 個變異沒有存活）→ C2 處理建議 **3eafeb0**（條件的 note 進 basis 與報告；真表的版本線整段比測試；bios-discovery 寫明實作前提；linux-firmware 出處寫完整）→ CI 綠 → **PR #110 已開**，已通知 C0。C0 的驗證排在 #109 之後，**這段期間 #110 不推 commit**。驗證後要改的（已記下）：0x8012 的 note 補「這個 patch 對應的 CPU（資料中心 Naples）不一定能裝在這塊主機板，不代表整塊板子受影響，請負責單位確認」；C0 決定 (2) 也要做，但不能靠比對 note 的文字（M7b-2 原則）：條件加結構化欄位 `segment`，值只收列舉 client／datacenter／embedded，和公告表格的分區對應（notes 寫明怎麼對）；validate 檢查列舉值；值是 datacenter 時，報告加固定的提示句；改表要更新 TABLE_SHA256。範圍：(a) CSME 18.0／15.x 的列；(b) AMD 微碼／PSP，只收能和 SBOM 欄位逐一對上的列，對不上就寫「公告格式無法機器比對」；(c) FSP，公告沒寫版本就不收並寫明原因，報告繼續顯示「資料庫沒有資料，以廠商公告為準」。預驗後開 PR。
> 2. **D-046 BIOS 的準備**（只調查與設計，實作等 C1 的 Jetson 介面）：調查代理（sonnet、medium）**完成**，草案 `$AGENT_TMP/dumpling-tmp-c2-d046/design.md` 已送 C0 → **C0 決定 D-059**（wp0/docs-batch-5 18c5fd5）：金鑰列在單一檔案，由人用兩個獨立來源核對，核對前只算 same-origin；OpenPGP 用 gpgv 做成 pipeline/lib 的共用工具；新版本＝新資料夾加 `status: candidate`（firmware_plan 報 GAP「預期值未審」）；ASUS、NUC、NVIDIA 需人工；GitHub 封存照 D-027 (5)。設計文件 docs/notes/c2-bios-discovery.md 已寫好（暫存 `$AGENT_TMP/dumpling-tmp-c2/c2-bios-discovery.md`），跟規則表第二批的 PR 一起進。實作等 C1 的發現介面。
> 3. **5674 對照表 PR**：等使用者確認後插隊做。
>
> **需人工（C0 會轉給使用者）**：(a) INTEL-SA-01152／01209／01280／01315／01372 的版本值要用瀏覽器直接對照 Intel 頁面，才能把出處改成 `direct`（01209 的 18.0.10 配對尤其要核對）；(c) B550M 和 ASRock 的微碼 0x8012（Naples 的 CPUID）affected 建議，要確認客戶端是否受影響；(b) 規則表的規則（#110 合併後是 11 筆）從 preliminary 改成 confirmed，要負責單位逐筆確認（步驟見 `docs/notes/c2-firmware-advisory.md` 的「確認規則的步驟」）。
>

> **現況（2026-11-13，第二台 WSL2 重開後）**：C2 已在第二台接手（D-045）。worktree `$AGENT_TMP/dumpling-wt-c2-amd`（wp3/amd-psp，從 origin ebac3e9 重建）。AMD 三個公開樣本（B550M 3404、B650M 1807、ASRock PG4 3.40）已在第二台重新下載並核對 sha256 OK，放 `$PUBLIC_IMAGES/bios/`；main 的 Protectli、NUC11、OVMF、vbios、供應商 SBOM，以及 csme-new 的 NovaCustom V540TU 也都用 firmware-fetch 下載核對 OK（放 `$PUBLIC_IMAGES/<bios|vbios|sbom>/<名稱>/`）。代理上限照 D-048（每對話 3 個：2 寫＋1 驗；整台 10；負載 >12 或可用記憶體 <4 GB 不開）。
>
> **開出去的代理**
> - 寫程式（Sonnet 5.5，effort high）：D-047 (1) 歧義規則改窄＋(2) 拿掉 sys._getframe，分支 `wp3/amd-psp`，暫存 `$AGENT_TMP/dumpling-tmp-c2-amd47/`（samples、out、venv 留給驗證用），狀態：**完成**（第三輪 **29a2cc9**）。F1–F4 和建議 1–6 都修了：上限、限制、超時一律無法判斷；走訪依深度逐層；任何 loop／limit 都讓競爭讀法全部 ambiguous。上一輪的重現腳本全部符合要求，test_amd_psp 共 90 個，本機 431 passed，99／25／101 不變
>   - 第一輪完成 **9fc6d1e**。(1) 改成依結構檢查採用／拒絕：checksum、條目範圍、slot header、combo 子目錄、目錄表不落在自己的條目裡。恰好一種讀法通過就採用，另一種讀法記 `reading-rejected`（ATTENTION）並附證據；都通過但內容不同、或都不通過，仍是 GAP。真樣本 SBOM 元件數：B550M 21→99、B650M 2→25、ASRock 101→101；B550M expected 3 項 OK。本機 408 passed
>   - 第二輪：(2) 第一輪改用 `Scan.layers` 計數，這不在介面約定內，C2 決定改照 D-047 字面：原始位元組有任何 AGESA 標記就 complete=False，只在原始位元組有的值照樣列出。三個真樣本的原始位元組標記數都是 0，結果不受影響。第二輪完成 **1cd25aa**：SBOM 元件數仍是 99／25／101，B550M expected 3 項 OK，本機 406 passed
> - 驗證（Sonnet 5.5，effort high）：複驗 ebac3e9..1cd25aa（D-047 兩點，加上 ebac3e9 本身還沒複驗的部分），暫存 `$AGENT_TMP/dumpling-tmp-c2-verify47/`（重現腳本放 scripts/），狀態：**完成：驗證不通過**（1cd25aa）
>   - 真樣本、證據重算、frame 移除都確認 OK（99／25／101、expected 3 OK、2 萬次 fuzz 零例外）
>   - 應修 F1：上限截斷被當成「不通過」，沒檢查的讀法讓另一邊被採用
>   - 應修 F2：工具不支援的條目（mode 3、MAX_BLOB）被當成反證
>   - 應修 F3：超時中途的半個目錄被拿去採用
>   - 應修 F4：loop／MAX_DEPTH 讓結果依賴處理順序
>   - 建議：存活的變異要補測試；FV 外非空白位元組裡的 LZMA 會讓 AGESA complete=True 卻漏搜；排序鍵；notes 精簡
>   - 已交回寫程式代理修正
> - 驗證（Sonnet 5.5，effort high，新代理）：二次複驗 ebac3e9..29a2cc9，暫存 `$AGENT_TMP/dumpling-tmp-c2-verify47b/`，狀態：**完成：驗證通過**（29a2cc9）
>   - 沒有應修項目。F1–F4 都確認修好
>   - 順序打亂 fuzz：合成 4200 張、真樣本變異 315 次，零差異、零例外
>   - 證據用獨立腳本重算過；99／25／101、expected 3 OK、431 passed
>   - 建議（不擋）：檔頭與程式不一致、AGESA 值超過上限時要 complete=False、members 排序、補邊界測試、notes 寫取捨、拿掉歷史口吻
> - 寫程式代理第四輪（收尾）：**完成** **48058e1**。程式只改了排序，另加 AGESA 不同值上限時 complete=False；C2 已看過 diff。test_amd_psp 共 103 個，99／25／101 不變
> - **C2 已把 origin/wp3/csme-new 併進 wp3/amd-psp → ca80b27**：只有清單衝突，三處都保留兩邊的項目。main 仍是 26a6377，不用併。本機 C2 測試組 527 passed。所有代理都已結束
>
> - 寫程式（Sonnet 5.5，effort high）：D-043 (1) 的 Intel 部分（微碼公告比對：固定 commit 的 Intel microcode release notes → 資料表 → CPUID＋rev 比對；CSME 加 NVD CPE），分支 `wp3/fw-advisory`（從 main 26a6377 開，worktree `$AGENT_TMP/dumpling-wt-c2-advisory`），暫存 `$AGENT_TMP/dumpling-tmp-c2-adv/`，狀態：**完成 5bddbf8**。NVIDIA vBIOS 那項要用 gpu-firmware 對照表，等 M2 進 main 才做
>   - 資料表：microcode-20261110 的 releasenote.md（commit d71fe4e2…，sha256 338b556b…），45 個 release、920 列，SA 只列在 release 層級
>   - 結果分四種：affected-candidate（候選）、older-no-sa、up-to-date（不代表沒有漏洞）、NOT_ASSESSED（資料庫沒有資料，以廠商公告為準）；vuln-assessment 仍是 NOT_ASSESSED
>   - CSME CPE：NVD 的 product 是 converged_security_management_engine_firmware，版本只到三段，NVD 資料止於 2022
>   - **D-051（C0 決定）**：family 讀不出來時 major ≥ 11 推定為 CSME（cpe-basis=inferred）。報告要寫明「family 是由版本推定、比對結果待人審」，這句還要補；若預驗找到公開反例就改回 GAP，並通知 C0
>   - CI tests 43436190471、firmware 43436194559（進行中）
> - 驗證（Sonnet 5.5，effort high）：預驗 wp3/fw-advisory 5bddbf8，暫存 `$AGENT_TMP/dumpling-tmp-c2-verify-adv/`，狀態：**完成：驗證不通過**。
>   - 確認沒問題的部分：資料表重現 OK；獨立解析器對照一致；差分測試 2188 案例一致；6 份樣本微碼核對了原檔行號；major ≥ 11 沒找到 TXE／SPS 的反例，D-051 維持
>   - 應修 1：揭露表（New Disclosures Updated in Prior Releases）沒有納入候選
>   - 應修 2：20250812 的散文會影響 ADL 等的候選，只放在 unparsed
>   - 應修 3：同 F-M-S 被新的 mask 取代時，舊 mask 被標 up-to-date
>   - 應修 4：cpe-basis 的依據句不實（漏了 AMT）
>   - 建議：補邊界測試；validate 的強化；產生器超線性；授權方面（release notes 沒有明確授權）只留事實性欄位
>   - 供應商 SBOM 的公告比對還沒做，等 supplier-normalize 合併後由 C2 處理
>   - 已交回寫程式代理修正：**完成 9e8e59e**（4 項應修和建議都修了）
>   - C2 併入 main → **03b33cd**：3 處清單與說明衝突；648 passed；NovaCustom V540TU 現在帶 CSME CPE 18.0.10（inferred）
>   - CI tests 43443887986、firmware 43443892464
> - 驗證（Sonnet 5.5，effort high，新代理）：複驗 wp3/fw-advisory 03b33cd，暫存 `$AGENT_TMP/dumpling-tmp-c2-verify-adv2/`，狀態：**完成：驗證不通過**
>   - 前輪 4 項確認修好；獨立 oracle 約 33 萬個案例 0 不符
>   - 應修 1：AMD 微碼已解析 19 份，報告與 CI 摘要卻寫「沒有解析」；AMD 元件也沒有 advisory-match
>   - 應修 2：06-be-00/19（ADL-N＋TWL）的散文對照被整組設成 GAP，候選因此漏列
>   - 應修 3：notes 有過時的地方，以及寫起因的句子
>   - 建議：revert 註記；cpe-basis 改成列舉值（listed／inferred）；註解邊界；補測試
>   - 已交回寫程式代理（第三輪）：**完成 d8a20ec**。AMD 元件都有 advisory-match=NOT_ASSESSED，報告照實寫「已解析 N 份」；06-be-00/19 已納入（散文對照 30 個 key、0 個 GAP，AZB 加註）；cpe-basis 改成 listed／inferred；633 passed，四個樣本的 expected 全 OK
>   - CI tests 43447781681、firmware 43447786318
> - 驗證（新代理）：複驗 wp3/fw-advisory d8a20ec，暫存 `$AGENT_TMP/dumpling-tmp-c2-verify-adv3/`，狀態：**完成：驗證不通過**
>   - 前一輪 3 項都修好了；oracle 差分 2417＋21 萬個案例 0 差異；四個樣本逐行核對過
>   - 應修是 2 處 AMD 文字：DT 報告的標籤寫成「Intel 微碼與 ME」；amd 是 None 時 CI 欄寫「已解析 0 份」
>   - 寫程式代理第四輪：**完成 7ebeacc**（併入 main 時 7dbdc86 沒有衝突；2 處 AMD 文字已修；CI 欄抽成 firmware_advisory_cell.py；family 矛盾不推定；加了 .gitattributes；638＋177 passed；四個樣本 OK）。diff 由 C2 看過
>   - CI tests 43451689061、firmware 43451693975
>   - **C0 選 (a)**：CI 綠就開 PR → **PR #46 已開**。C0 的獨立驗證（7ebeacc）：**通過**。依 C0 的要求補了一項：沒有 Intel 微碼時也要寫「資料庫沒有資料」，加上 ci 的「- -」修正和 notes → **bb649a5**（816 passed，CI 已觸發）。**#46 已合併（main dde7467）**
>   - C0 已把上限補進 D-051（a3cf183）：major 11～30 才推定 CSME；cpe-basis 用列舉值 listed／inferred
>
> - 寫程式（同一個 AMD 代理，第五輪）：C0 驗證後的 3 項修正，分支 `wp3/amd-psp`，狀態：**完成 34fd4f9**
>   - checksum 不符的目錄標 untrusted，只經由它找到的目錄標 untrusted-path（dir-untrusted-path），都不採用
>   - D-050 的兩個前提已寫進 notes 與報告依據；firmware.yml 的兩種口徑分開寫
>   - 本機 532 passed，99／25／101 不變；C0 的重現由 C2 親手跑過
>   - CI tests 43435020981、firmware 43435026101 **綠**
>
> - 寫程式（Sonnet 5.5，effort high）：CSE layout Size 0x60 的支援。分支 `wp3/cse-layout-size`（從 main c0a54eb 開，worktree `$AGENT_TMP/dumpling-wt-c2-cse60`），暫存 `$AGENT_TMP/dumpling-tmp-c2-cse60/`。先找公開的 Arrow Lake／Lunar Lake／Panther Lake／Wildcat Lake 樣本，找不到就做合成測試，並寫明沒有公開真樣本核對。狀態：**完成 dc7589a**
>   - 公開真樣本 Dasharo NovaCustom NUC BOX v0.9.2（Arrow Lake-U/H FSP）：Size 0x60、CRC 相符、RBEP＝NFTP＝18.1.18.2724，有 release notes 為出處；已登記成 `firmware/bios/novacustom-nuc-box-arl-v0.9.2`
>   - Size 逐值列舉 0x40／0x48／0x58／0x60；+0x58 之後要全 0，否則 GAP
>   - 其他 7 個樣本改動前後逐位元相同；本機 221 passed
>   - CI tests 43443071116、firmware 43443076668 **綠**
> - 驗證（Sonnet 5.5，effort high）：預驗 wp3/cse-layout-size dc7589a，暫存 `$AGENT_TMP/dumpling-tmp-c2-verify-cse/`，狀態：**完成：驗證通過**（dc7589a）
>   - 應修是公開文字：4 處「以前…現在」
>   - 建議：微碼出處要寫到正確小節；license.url 改指 release notes 頁；補測試（0x44～0x54、ELog 非 0、BP 落在表內）
>   - C0 私有檔複核：CSME 18.1 那份 found；19.0、21.x 那兩份因為表尾非 0 而 GAP
>   - → **D-053**：表尾非 0 時，CRC 相符、BP 全過、RBEP＝NFTP（或有 FTPR）三項都成立才採用，並記 ATTENTION 列原始值，用合成測試
> - 寫程式（同一個 cse 代理，第二輪）：文字修正＋建議＋D-053，狀態：**完成 c185446**
>   - 表尾非 0 時，CRC、BP、版本三項都成立才 found，並記 `layout-undocumented-fields`（ATTENTION，列原始值），整份狀態變 ATTENTION
>   - test_intel_cse_layout 共 132 個；7 個樣本逐位元相同
>   - 授權改指 release notes 頁，沒有出處的授權名稱拿掉了；V540TU 的 license 還沒核對
> - C2 併入 main cc7d101 → **40bdd2f**（沒有衝突，581 passed）；CI tests 43449879817、firmware 43449885845
> - 驗證（新代理）：預驗 wp3/cse-layout-size 40bdd2f（D-053），狀態：**完成：驗證通過**，沒有應修（差分 fuzz 12,000 次 0 不同；7 個樣本逐位元相同）
> - **C0 私有檔複核 40bdd2f：通過**（3 份都 found；表尾非 0 的兩份有 ATTENTION 和原始值）
> - 寫程式（cse 代理第三輪）：收尾**完成 28a008e**（只動 4 個檔案：notes、V540TU yml、intel_cse_layout.py 兩行 docstring、測試；ast 相同；test_intel_cse_layout 共 141 個）。CI 兩個都綠 → **PR #48 已開**；C0 的獨立驗證：**通過**。和 main dde7467 有衝突 → C2 併入 → **93361c1**（只有 PROVENANCE 衝突；874 passed；五個樣本 expected 全 OK；CI tests 43466739722、firmware 43466739438）→ **#48 已合併（main 5b444ab）**；worktree `dumpling-wt-c2-cse60` 已移除
>   - 代理的暫存 `$AGENT_TMP/dumpling-tmp-c2-cse60/tmp`、`pytest` 被安全檢查擋下沒刪，**要使用者手動刪**
>
> - 寫程式（Sonnet 5.5，effort high）：D-043 (1) NVIDIA vBIOS 公告比對，分支 `wp3/nvidia-vbios-advisory`（從 main dde7467 開，worktree `$AGENT_TMP/dumpling-wt-c2-nvvbios`），暫存 `$AGENT_TMP/dumpling-tmp-c2-nvvbios/`：抓鏡像 → 審核 gpu-firmware 公告並填表 → 依版本與裝置 ID 比對 → 寫進報告；不改 C1 的檔案。狀態：**完成 9113d4a**
>   - 鏡像 commit 98dc5d70（2026-11-10），gpu-firmware 群組只有 5674（HGX／DGX VBIOS、LS10）→ 判為 not_applicable（C2 代理初審，待負責人確認）；目前沒有可以機器比對的顯卡 vBIOS 公告 → 所有 vBIOS 都是 NOT_ASSESSED（no-row）
>   - 新模組 `tools/cra/nvidia_vbios_advisory.py`：依版本、PCI vendor／device 比對；鏡像超過 90 天時 fixed 降成 NOT_ASSESSED
>   - 需要 C1 的介面：validate_table 支援十六進位版本與裝置欄位、表要記鏡像 commit → C0 已記進 M7 清單（D-056 的 M7a2，由 C1 做）；C2 已回覆 C1 欄位：validate_table／InputError、5 段十六進位版本、pci_vendor／pci_devices、頂層 mirror{commit,commit_date,fetched_utc}、reviewed_until＝看過的最新公告日期（已說定）。C1 開始做 M7a2 前確認了 6 點，C2 的回覆：commit_date 兩種格式都收、mirror 允許 note 這類額外鍵；mirror 格式錯誤 → InputError（我們這邊會變 table-invalid），缺少 → GAP；未審核列也檢查版本格式；not_applicable 允許額外欄位；subsystem 先不加；bulletin 格式規則兩邊用同一套。C1 的 M7a2 **已合併（PR #65，main d73ff86）**：bulletin 只收 ^[0-9]{1,8}$；它直接改了我們的 test_naive_now_and_naive_fetched_do_not_raise（沒有時區 → table-invalid），並在錯誤訊息加上英文字樣。advisory-polish 會用同一條 bulletin 規則，檔頭第 8 點和 notes 改成「格式錯 → table-invalid、過期或在未來 → table-stale」，載入時就先檢查
>   - PR 說明要寫清楚：5674 判為不適用，待負責人確認
>   - C2 在 run.d 清單補上新測試檔 → **3111d52**；本機 931 passed
> - 驗證：預驗 wp3/nvidia-vbios-advisory 3111d52，狀態：**不通過**（應修 1 項：測試吃牆上時鐘，2027-02 起會讓 CI 轉紅；建議：5674 標成 reviewed 讓 candidates 回 OK、沒有提醒負責人，要改回待審；矛盾的列可能判成 fixed；每個影像的 vendor；多個版本字串；過期要升 ATTENTION；5561 寫進 notes）
> - 寫程式（nvvbios 代理第二、三輪）：**完成 3d270fe**（時鐘可注入，假時鐘 2027／2030 年都 1130 passed；5674 改回待審，candidates 回 ATTENTION；reviewed_until＝看過的最新公告日期，與 C1 說定；矛盾的列擋下；每個影像的 vendor；version-ambiguous；過期升 ATTENTION；5561 寫進 notes；併入 main d1f57c6）
> - 驗證：複驗 3d270fe：**不通過**。比對規則 OK（18000 次 fuzz 沒有誤判成 fixed），3 項應修都在文字或測試：workflow 註解寫「判定不適用」與現況矛盾；輸出與文件還有「不適用」；確認後有測試吃牆上時鐘
> - 寫程式（nvvbios 第四輪）：**完成 91a5be2**（workflow 註解照實寫；「不適用」措辭全部拿掉；conftest 固定時間；terminated 缺鍵 fail-closed；Table.confirmed；確認後要改的 6 個測試寫進 notes；1140 passed；CI tests 43490925483、firmware 43490929895）
> - 驗證：第三次複驗 91a5be2：**通過**（2 處文字：「人工審核過的」、測試標題的歷史口吻；建議：有未審核的列也算未確認）
> - C2 自己修：**80c96ab**（7 處措辭；confirmed 也要求沒有未審核的列；補測試）→ 併入 main → **7f64fe0**（1141 passed；CI tests 43495681542、firmware 43495686116）→ CI 兩個都綠 → **PR #59 已開**（head 7f64fe0）；C0 的獨立驗證：**通過** → **#59 已合併（main 77ef634）**，worktree nvvbios 已移除。後續 2 項（報告的「對照表」行要算進 unreviewed_rows；md_esc／firmware_mdsafe 跳脫 @，或把 bulletin 欄限成數字）→ `wp3/advisory-polish`：**已從 main 5cf2eaa 開**（worktree `$AGENT_TMP/dumpling-wt-c2-polish`，暫存 `$AGENT_TMP/dumpling-tmp-c2-polish/`），寫程式代理**完成 b9e8585**（已併入 main 030edd2；CI tests 43515577897、firmware 43515583185 綠；渲染測試在 CI 實際執行，c2-x86 906 passed、0 skip；新增 tests/run.d/c2-requirements.txt；email 處理用 cmark-gfm 全枚舉約 500 萬個字串，0 個連結）→ 預驗：**不通過**。應修 2 項：xmpp: 形式在 cmark-gfm 仍會連結；256 字元回看上限可以繞過（附已驗證的候選修法）。其他改動都驗證正確，沒有假 OK → 寫程式代理修正**完成 916db7a**（xmpp／mailto 冒號後插 ZWSP；_earlier_at 線性、拿掉上限；name@version 過 md_safe；_email_like 線性；processed:false 的說法改寫；補變異測試；PyYAML 授權；md_esc 濾 C 類並跳脫 ~；併入 main e21adb0；CI tests 43523694326、firmware 43523697937 綠；909 passed）→ 複驗：**通過**（916db7a，沒有應修）→ C2 自己處理建議：fd8d9d1（md_esc 退路 fail-closed、渲染樣本、時間門檻 5 秒、未正規化的說明）＋ 4b79f22（樣本改用 example 網域）→ 併入 main ba1d9ee → CI 兩個都綠（910 passed）→ **PR #96 已開**（head 4b79f22）。C0 的獨立驗證（effort high）：**不通過，只有 1 個測試缺口**（md_esc 退路的 @ 處理沒有測試守著），另建議證明 validate_ids／validate_mirror 第二防線有效 → C2 自己補 **688428d**（退路的提及形式測試；C1 檢查換成放行替身時兩道防線自己會擋；變異檢查都會抓到；1695 passed；CI tests 43548083452、firmware 43548083456、dt-smoke 43548083517 綠）→ **#96 已合併（main ef576c3）**（追加項目：併 main d73ff86；C2 程式的 `^…$`＋match 全面改成 fullmatch；時間格式和 C1 一致；stale／invalid 的說明 3 處與載入檢查；bulletin 用 ^[0-9]{1,8}$）。CI 要裝 markdown-it-py 那項：不改 tests.yml（C0）和共用的 requirements（C1），改用 C2 自己的 run.d venv 加上 C2 專用、固定版本的套件。要做的項目：#59 的 2 項（對照表那行算進 unreviewed_rows；md_esc 的 @ 或把 bulletin 限成數字）；supplier-followup 複驗的建議（CI 要裝 markdown-it 或缺了就失敗，靜默 return 改成 skipTest；SPECIAL 用字面常數釘住；計數邊界測試；只有零寬或控制字元的階段名稱也算空名稱；email／xmpp 自動連結；整份不處理時 supplier_dumpling_props 也要計數；_iter_components 的 MAX_UNNORMALIZED）；#60 驗證的建議（只有零寬字元的名稱、單列 OK 時沒有說明；pedigree／services 裡的供應商 dumpling: 標記沒改名；email、mailto:、xmpp: 自動連結；CI 安裝 markdown-it-py）。scan-status-check 不一致的那項 → C0 已列入 M7b。**5674 的初審意見要由負責人確認**（C0 已問使用者，等回覆）
>
> **本機背景工作**：無。**CI**：ca80b27 的 tests 43429449008、firmware 43429452991 **綠**；firmware-expect 五個樣本全 OK（B550M 3、Protectli 11、NUC11 2、NovaCustom 2；OVMF 沒有 expected）。

### 公開資料規定（D-042／D-043，重要）
repo 裡的所有文字（程式註解、文件、commit 訊息、PR 說明、firmware.yml、STATUS）**不能提到這兩項工作的起因**，也不能寫是哪種產品或平台需要它。一律寫成「擴充 AMD 平台／新世代 Intel CSME 的解析範圍」，選樣本只講技術理由（例如「沒有 $FPT 的分割區配置」「有 L2 目錄的 PSP」）。只用公開可下載的樣本和公開資料；不使用、也不索取任何公司的 BIOS 檔。代理的指示也照這個寫，不要告訴代理起因。

### 已完成
- M3（C2 唯一的里程碑）：PR #14 合併（main b6d341a）。已合併的 PR：#7、#8、#14
- D-042 新世代 Intel CSME：分支 `wp3/csme-new` **61e8ef7**，預驗＋複驗都**通過**
  - 新模組 `tools/cra/intel_cse_layout.py`：CSE layout table（1.7 驗 CRC-32，Size 從 +0x10 起算，認 0x40／0x48／0x58；1.6 靠表長 0x48＋後面全 0xFF 辨識，讀 BP1…BP5）→ BPDT v1／v2 → FTPR，或 RBEP 與 NFTP 兩種都有且版本相同 → `.man` 的 `$MN2` 版本；矛盾、單一來源、結構不一致 → GAP；整個 BP 都是 0xFF 才算清除。`x86_firmware.py` 只在舊的 `$FPT` 路徑（`me_info_fpt`）沒找到時才走這條
  - 公開樣本 `firmware/bios/novacustom-v540tu-mtl-v1.0.1`：改動前 unknown → 18.0.10.2285。expected 有 `intel_me`，以及微碼 000A06A4／0xE6／0x25（出處：Dasharo release notes 原始 HTML、Intel microcode-20250812 的 releasenote.md，我都直接抓原始檔核對過）
  - 驗證：fuzz 約 36 萬次零例外，44 個變異全殺；Protectli、NUC、OVMF 新舊輸出逐位元相同。CI（70db3f6）firmware 43382783573、tests 43382788001 綠；61e8ef7 只改文件一行
  - 文件：`docs/notes/c2-csme-layout.md`
- supplier-normalize（M3 之後的收尾，C0 同意合成一個 PR）：分支 `wp3/supplier-normalize` **8a960c0**，內容完成
  - (1) 供應商 SBOM 上傳前的最小正規化：`pipeline/lib/firmware_sbom_normalize.py`。報告的假 OK 路徑已堵住（`firmware_dt.py` 的 `attention_reasons`）。預驗通過
  - (2) `firmware_fetch.py` 改 import C1 的 `pipeline/lib/fetch_verify.py`：已先併 `origin/wp1/m2`（54dbf48）
  - CI tests 43323859797、firmware 43323866206 綠。五個真樣本全 ATTENTION；NVIDIA「有表」路徑跑出 `C-nvidia-bulletins-db ATTENTION`（5674 待人審）

### 進行中：D-042 AMD 平台（分支 `wp3/amd-psp` **ebac3e9**，從 main 26a6377）
- 新模組 `tools/cra/amd_psp.py`：
  - 目錄：EFS（依視窗大小分三張位置表，與 coreboot 相同）→ combo／L1／L2 的 PSP 與 BIOS 目錄、A/B 復原 slot header（ISH checksum 照 coreboot amdfwtool.c:854）；目錄 checksum 是 Fletcher-32，照 coreboot 的寫法
  - 內容：PSP 韌體標頭版本；AMD 微碼的 patch level、日期、equivalence id（CPUID 只在有等價表時才填）；AGESA 字串
  - GAP：未知 type、size 0（有 destination 的 APOB 0x61 除外）、壓縮條目、Promontory、AGESA 截斷
  - 歧義：同一位置只要被兩種基底讀過，就是歧義（C0 決定：一律 GAP、兩邊都列，不選邊），歧義目錄的條目不進 SBOM
  - `analyze()` 不丟例外
- 公開樣本 `firmware/bios/asus-prime-b550m-a-3404`。expected 有 `amd_agesa` "1.2.0.B"（我用 ASUS API GetPDBIOS 核對過）和 `amd_microcode` 兩份（與 linux-firmware c4586ffaac0c 位元組相同）
- 驗證歷程：
  - 預驗 41353d3 **不通過**（4 項應修）→ f41f5eb 修完
  - 複驗 f41f5eb **不通過**（1 項應修：目錄去重只看 offset、不看基底）→ ebac3e9 修完：目錄紀錄改以（位置，基底）為單位、與處理順序無關，另做了建議 a／b／c／e
  - **ebac3e9 還沒有複驗**
- ebac3e9：CI tests 43397906497、firmware 43397901286 綠（expected 3 項 OK）。本機 c2-x86-firmware 372（test_amd_psp 52 個）、c2-firmware OK、c1-tools 3166
- 驗證代理的重現腳本在這台的 `$AGENT_TMP/dumpling-tmp-c2-verify-amd/scripts/`、`scripts2/`（t1～t14、fuzz1～4、fl.py、mut3），第二台沒有這些檔案；需要時照複驗報告的描述重寫
- **已由 C0 決定（D-047，見下一步 1）**：ebac3e9 的歧義規則很保守
  - ASUS B550M 的 PSP 韌體版本 78 個全部進不了 SBOM，SBOM 只剩 21 個元件（映像、19 份微碼、AGESA）
  - ASUS B650M-A 1807（只在 notes 做過驗證）只剩 2 個元件；ASRock B550 PG4 沒有歧義，不受影響
  - 較窄的替代規則：只讓「不歧義路徑讀出的那筆」確定，另一種基底的讀法只列出，不連帶讓確定的那筆變歧義。代理沒有實作，notes 有寫這個取捨
- **新發現（已由 D-047 決定拿掉）**：AGESA 搜尋的「位置比對」（建議 a）用 `sys._getframe(1)` 讀 C1 `uefi_image` 呼叫端的區域變數 `where`、`out`（amd_psp.py:746、:860 附近）
  - 這不在 C1 的對外介面約定裡，屬於脆弱的耦合；失敗時方向是保守的（標成不完整）
  - 處理選項：(a) 請 C1 在 `uefi_image` 提供正式的回呼或來源資訊；(b) 拿掉 frame 讀取，只要原始位元組裡有任何標記不在走訪範圍內，就一律 complete=False
  - D-047：採 (b)；(a) 留到 M7
- 其他已知限制：壓縮的 BIOS 條目（0x62）和壓縮的微碼不解壓；真樣本的 AGESA 搜尋仍是「不完整」（2 個 `CE3233F5-…` GUID-defined section、1 個 FFS 檔的 section 串不乾淨）

### 下一步（新對話照這個順序接手）
1. **D-042 AMD**：C0 已決定（**D-047**，在 wp0/docs-batch-4），照這兩點修（**寫程式代理已派出，進行中**），改完和 ebac3e9 的改動一起複驗：
   - (a) **歧義規則改窄，但要有校驗佐證**：同一位置被兩種基底讀到時，只有一種讀法的目錄通過自身的結構與校驗（目錄 checksum、條目範圍都在映像內等），就採用那一種的條目；另一種只列出來，並附上它沒通過的證據。兩種都通過而且內容衝突，或兩種都不通過 → 維持 GAP。（我的補充：子目錄要沿用被採用那一讀法的基底；測試要涵蓋「一邊 checksum 壞」「兩邊都過且內容不同」「兩邊都壞」，以及處理順序反過來結果相同；真樣本 B550M、B650M 重跑，報 SBOM 元件數的變化。）
   - (b) **拿掉 `sys._getframe`**（amd_psp.py:746、:860 附近）：原始位元組裡只要有 AGESA 標記不在走訪範圍內，就標「搜尋不完整」（complete=False）。需要精確結果的話，M7 再請 C1 提供正式回呼介面，現在不跟 C1 談
   - **已完成**：複驗兩次，第二次在 29a2cc9 通過；收尾 48058e1；併入 csme-new，得到 ca80b27。CI 綠、已通知 C0。**C0 回覆：PR 先不開**，等兩件事：(1) sca-center 用私有檔在本機驗 ca80b27；(2) C0 已對 ca80b27 派獨立驗證代理。兩件都沒問題，C0 會通知開 PR，驗證報告由 C0 貼。「目錄表落在自己的條目範圍裡」要不要補進 DECISIONS，C0 等驗證結果再決定。**更新**：C0 對 ca80b27 的獨立驗證「通過」；延伸證據定為 **D-050**（wp0/docs-batch-4 b5c5015）。開 PR 前要修 3 項：(1) checksum 不符的單一讀法目錄仍被標 adopted，它的 L2 子目錄版本因此進了 SBOM；(2) notes 和報告依據要寫明 D-050 的兩個前提；(3) firmware.yml 的目錄與條目數要把兩種口徑分開寫。**已派寫程式代理到 wp3/amd-psp 修**（第 1 項做法：untrusted／untrusted-path 不採用），34fd4f9 的 diff C0 已看過，沒問題；CI 兩個都綠。**PR #39 已合併**（main c0a54eb，內容與 34fd4f9 相同）。worktree `dumpling-wt-c2-amd` 已移除。遠端的 `wp3/amd-psp` 已自動刪除。遠端的 `wp3/csme-new` 要刪，但刪除指令被權限擋下，**等使用者決定**（它的 commit 都保留在 refs/pull/39/head 裡，刪了不會遺失）。**私有檔驗證已由 C0 跑完**（ca80b27，結果不進 repo）：沒有當掉，也沒有確知錯誤的值；ME 是 GAP，因為 CSE layout 的 Size 0x60 不在支援清單。這一項**不擋**這次 PR，C0 看過 diff 就請 C2 開 PR。PR 說明草稿在 `$AGENT_TMP/dumpling-tmp-c2/pr-body.md`
   - 把 `origin/wp3/csme-new` 併進 `wp3/amd-psp`。會衝突的有 `docs/PROVENANCE.md`、`tests/run.d/c2-x86-firmware.sh`（兩邊都改了最後的測試清單），x86_firmware.py 兩邊改的是不同段落
   - 併 origin/main（D-021：有衝突才併，開 PR 前確認只剩自己的改動）
   - 重跑 CI
   - **先通知 C0（sca-center 端要用私有檔在本機驗證）**，再開一個 PR，標題「[WP3] 擴充 AMD 平台／新世代 Intel CSME 的解析範圍」，PR 說明照公開資料規定寫
   - 驗證由 C0 派，C0 合併
1b. **CSE layout Size 0x60 的支援**（**進行中**，見上方代理）：標準答案用公開可下載的新世代 BIOS 更新檔，要確認 Size 是 0x60、CRC 相符、RBEP 和 NFTP 一致；找不到公開樣本就用合成測試，並在 notes 寫明「沒有公開真樣本核對」。順便評估更大的 Size 值。repo 裡只寫技術理由，不索取私有檔
2. **supplier-normalize**（**M2 已合併**。C2 已併入 main cc7d101 → **1322c67**：C2 沒改過的檔案一律取 main 的版本，只有 PROVENANCE 和 run.d 是手動合併；755 passed；CI tests 43449745772、firmware 43449751297。預驗（1322c67）：**不通過**，只有兩項文字問題：1.4 schema 的 Apache-2.0 沒寫進 PROVENANCE；notes 有歷史口吻和過時的 OK 列。程式行為 OK。→ 寫程式代理修正**完成 58cbff0**（授權已補；歷史口吻已拿掉；Dasharo 那列改成 ATTENTION；dup_bomb 29.8→0.21 秒；dt-wait.rc 不是 0 就是 GAP；稽核紀錄有測試；252＋516 passed；CI tests 43459809789、firmware 43459815399）→ 再預驗：**不通過**（3 項：和 main dde7467 衝突，要小心 #46 advisory_match 對供應商 SBOM 的採信與跳脫；必要階段缺列仍 OK；locate 記憶體 50MB→約 11GB）→ 寫程式代理修正**完成 24299b2**（merge dd883e3 併入 main dde7467；供應商 SBOM 的 advisory-match 不採信，並經 _cell 跳脫；REQUIRED_STAGES 11 個，缺列就是 GAP；locate 1314→273 MB；279＋644＋49 passed；CI tests 43469023446、firmware 43469029811）→ 第三次預驗：**通過**（1 項小應修：空階段名稱的列被丟掉）→ C2 修正並併入 main 5b444ab → **9e92cc5**（1031 passed；CI tests 43477455899、firmware 43477460592）→ CI 兩個都綠 → **PR #54 已開**（head 9e92cc5）；**#54 已合併（main d1f57c6）**，worktree norm 已移除。後續 5 項 → 已從 main 開 `wp3/supplier-followup`（worktree `$AGENT_TMP/dumpling-wt-c2-supfu`，暫存 `$AGENT_TMP/dumpling-tmp-c2-supfu/`）→ 寫程式代理**完成 b152e6a**（重複列、空名稱列降成 ATTENTION；供應商 dumpling:* 改名成 supplier:dumpling:*；md_safe 跳脫 &→&amp;、@ 插零寬空白；1.4 commit 已補上；DT 5.2.0 的 BOM 上傳不讀 vulnerabilities（依原始碼），所以不移除；CI 兩個都綠）→ 預驗：**不通過**（只有 2 處公開文字：mdsafe 檔頭的歷史口吻、notes 的「已列入 M7」）；建議：md_safe scheme 繞過、固定文字斜體、超過 MAX_CHANGES 時計數不準、改名紀錄沒截斷 → 寫程式代理修正**完成 309959e**（併入 main 9f11a90；scheme 一律跳脫；固定文字放進反引號；計數改用真筆數；改名紀錄截短；空白階段名稱；CI 兩個都綠）→ 複驗：**通過**（1 處文字小修，在 de167c8 修）→ 併入 main 77ef634 → **8ffcba4**（1223 passed；CI tests 43499476026、firmware 43499481604）→ CI 兩個都綠 → **PR #60 已開**（head 8ffcba4）；C0 的獨立驗證：**通過** → **#60 已合併（main 5cf2eaa）**；worktree supfu 已移除：(1) 重複列或空名稱列是 OK 時記 note 或降級；(3) 供應商自帶的 dumpling:normalized-* 移除或改名；(4) md_safe 跳脫 @ 與 HTML 實體（參考 C3 #49）；(5) README 補 tag 1.4 的 commit ccbf7b5，並查 DT 是否套用上傳副本裡的 vulnerabilities，會套用就移除並記 SHA-256。(2) scan-status-check.py 是 C1 的檔案，C2 不改 → C0 已列入 M7：等 C1 的 M2 合併進 main → 併 origin/main（確定只剩自己的改動）→ 重跑 CI → 開一個 PR → 驗證（C0 派）→ C0 合併。現況：沒有任何真樣本能到 OK（保守、符合原則，不放寬）
2b. **D-043 (2) 規則表**（C0 調整的優先順序：advisory-polish 收尾後做）：設計草案已送 C0（檔案 `tools/cra/data/fw-advisory-rules.json` + `tools/cra/fw_advisory_rules.py`；一個公告一筆；component 用固定清單：amd_agesa／amd_psp／amd_microcode／intel_csme／intel_fsp／ami_core／bios_image；review 分 preliminary／confirmed；結果只給建議，不改 vuln-assessment；not-affected 記 vendor-statement；第一批：AMD-SB（AM4／AM5 的 AGESA）、INTEL-SA（CSME 14／18）、AMI-SA 1～2 則（SBOM 沒有 AMI 核心版本，所以是 NOT_ASSESSED））。**C0 已同意**：(a) 只給建議；(b) AMI-SA 先列出、一律 NOT_ASSESSED，AMI 核心版本的解析另開 PR、開工前要給設計；(c) 範圍照提案。補充兩點：affected 建議 → 狀態 ATTENTION 並列入待人審；schema 驗證要嚴，整張表不過就全部 NOT_ASSESSED（table-invalid）。→ 已從 advisory-polish 916db7a 開 `wp3/fw-advisory-rules`（worktree `$AGENT_TMP/dumpling-wt-c2-rules`，暫存 `$AGENT_TMP/dumpling-tmp-c2-rules/`），寫程式代理（sonnet、high）**完成 3030936**：7 筆規則全部 preliminary，有 TABLE_SHA256、AGESA 序列；真樣本 B550M／B650M／ARL 是 affected、Protectli 是 not-affected、V540TU 是 NOT_ASSESSED、NUC11 列出 AMI 相關公告；CI 綠；1364 passed。注意：Intel 頁面 curl 回 403，是透過摘要工具間接讀的 → 預驗：**通過**，沒有應修。事實查證：AMD 兩則、AMI 兩則、INTEL-SA-00391（NVD）、AGESA 16 筆都獨立核對過；**INTEL-SA-01280、01372 無法獨立核對**（NVD 沒有版本範圍）→ 寫程式代理收尾**完成 dd0de80**（sources[].verification：direct／summary-tool／independent:nvd，01280、01372 標 summary-tool，報告與 SBOM 都標出；TABLE_SHA256 更新；validate 怪型別一律 TableError；空白角色拒收；match-error → ATTENTION；補變異測試；文件修正；CI tests 43545837770、firmware 43545840451 綠，tests 首次因 c1-tools 的 xlsx 時間戳偶發失敗、重跑綠）→ C2 自己補 **d7f4444**（confirmed 的規則有 summary-tool 出處時 schema 拒收；本機 1828 passed）→ #96 合併後併 main → **0a107f5**（衝突只在 #96 改過的地方，採 main；本機 1849 passed；CI tests 43550041813、firmware 43550044127 綠）→ **PR #102 已開** → C0 的獨立驗證（high，0a107f5）：**通過**，合併前修 2 項 → C2 修 **1ec4af6**（note 與說明文件改用自己的話、PROVENANCE 寫明不抄原文、TABLE_SHA256 更新；AMD 7 個頁面 C2 自己用 curl 直接下載逐值核對：順序表 16 筆、7005 桌上型表與日期、7014 日期與值都相符，AMD 維持 direct；CI 三條綠）→ **#102 已合併（main 3661a9d）**。後續 → `wp3/rules-followup`（worktree `$AGENT_TMP/dumpling-wt-c2-rulesfu`）→ **PR #104**（head 0103e3e：順序表補 1.2.0.12〔AMD-SB-7064〕，1.2.0.11 逐頁搜尋 AMD 公告沒有出現、不收；firmware.yml 附網址；PSP 目錄標題不寫「 @0x」〔GitHub 可能當提及〕；1855 passed；CI 綠）→ **#104 已合併（main 288e657）**。
>
> **AMI 核心版本解析**（C0：開工前先給設計）：調查代理（sonnet、high）**完成**：AMI `$FID` 紀錄的 Core 欄位（四份公開樣本：ASRock B550 5.17、ASUS B550M 5.17、ASUS B650M 5.26、NUC11 5.19；C2 另用獨立腳本掃原始位元組核對相同）。設計草案 `$AGENT_TMP/dumpling-tmp-c2-ami/design.md`（含 C2 審閱）已送 C0 → **C0 同意，記成 D-058**（wp0/docs-batch-5）：低於修正版本 → affected 建議（附註：基底版本、回補看不出來、A1 未經 AMI／板廠確認）；不低於 → NOT_ASSESSED（ami-core-mapping-unverified），第一版不輸出 not-affected；FID 是自述值（D-050）；不得使用非公開或外洩的 AMI 資料 → `wp3/ami-core`（worktree `$AGENT_TMP/dumpling-wt-c2-ami`，從 main a1fe821）寫程式代理（sonnet、high）**完成 26c4a7d**（已含 main 288e657／#104；ami_core.py、uefi_gfx 收集、SBOM 元件 AMI Aptio V core、cond_ami 照 D-058、ibv-core 核對、firmware-expect 的 ami_core 鍵；四份 AMI 樣本 read：B550M 5.17、NUC 5.19、ASRock 5.17、B650M 5.26，規則建議 affected〔待人審〕；非 AMI 樣本 not-found；2363 passed；CI tests 43558510144、firmware 43558512393 綠）→ 預驗（sonnet、high，獨立驗證代理）：**通過**，沒有應修（解析 fuzz 5.2 萬次與 50 萬次 cond_ami 隨機呼叫，沒有 not-affected；四份樣本用獨立腳本從原始位元組重算，結果一致；firmware-ci 39 項 expected 全 OK；非 AMI 樣本的狀態不變；58 個變異中 8 個存活）→ 寫程式代理修 **bb1c499** → 複驗：**通過**（50 萬次隨機輸入沒有 not-affected；混合規則 864 種組合是 0 例；75 個變異抓到 72 個）→ C2 自己修 **0a8b94e**（GUID 名稱出處逐一具名含授權、文件改成現在式描述）→ CI 綠 → **PR #106 已開**，已通知 C0。C0 的獨立驗證：**通過**（應修 0）→ **#106 已合併（main 25d0914）**。驗證報告的建議 1–4 → `wp3/ami-followup`（worktree `$AGENT_TMP/dumpling-wt-c2-amifu`）**6827f8f**：廠商是 AMI 的規則一律不輸出 not-affected（降級原因依元件的核心狀態）；補 5 個存活變異的測試；採用可讀的紀錄並在 BIOS 層級揭露（C2 同意不出 GAP，請 C0 補進 D-058）；「結構不合的候選」原因放在 incomplete 第一項；NUC 改成兩份。2397 passed → 預驗（獨立代理，sonnet、high）：**通過**（55 萬筆逐筆比對：AMI 規則的 not-affected 是 0；非 AMI 規則和 25d0914 完全一致；8 份真樣本逐位元組相同）→ C2 補測試 **0fa59b7** → CI 綠 → **PR #108 已開**，已通知 C0（C0 直接看 diff，必要時再派聚焦驗證）。C0 已把 (a)「廠商是 AMI 就降級」、(b)「採用可讀的那份並揭露」補進 D-058（wp0/docs-batch-5 11fc085）。已合併分支的本機 worktree（polish、issueref、rules、rulesfu、mainchk）已移除，只留 ami。後續：降級時的原因代碼、incomplete 原因清單會截斷、2 個存活變異的測試。#104 的 listed 語意（表格列日期，不是公告發佈日）與其他列相同，說明併進這個 PR
>
> **Issue 參照（C3 轉來的 GitHub 實測）**：`wp3/issue-refs`（worktree `$AGENT_TMP/dumpling-wt-c2-issueref`）→ **PR #103**（head 09a205c）→ **已合併（main 10a9c82）**；合併後 main 的 tests 綠、本機 2267 passed、真樣本 firmware-ci 5 個 expected 全 OK：md_safe／md_esc（含退路）斷開 `#數字`、`＃數字`、`GH-數字`，regex 與 match._issue_refs_off 相同、冪等；本機 1700 passed、watch 413 passed；CI 綠；已通知 C0、C3
3. **D-043**（排在 D-042 之後）：韌體 SBOM 的公告比對，只用公開資料。順序是 (1) → (2)，每段完成通知 C0
   - (1) 自動比對：
     - NVIDIA vBIOS：用每日鏡像的 NVIDIA product-security CSAF 填 `tools/pilot/lib/nvidia-bulletins-gpu-firmware.json`，依 vBIOS 版本＋裝置 ID 判定受影響／已修補／NOT_ASSESSED
     - Intel 微碼：用 intel/Intel-Linux-Processor-Microcode-Data-Files 的 release notes（固定 tag／commit＋sha256）。SBOM 的 CPUID＋rev 比較舊時，列出中間的 INTEL-SA；讀不到 → GAP
     - Intel CSME：加 NVD CPE（converged_security_and_management_engine_firmware），並註明 NVD 資料不完整
   - (2) 規則表：比照 D-039，一個公告一筆（INTEL-SA、AMI-SA、AMD-SB），條件＝元件＋版本範圍，記出處、確認者（角色）、日期；結果只給建議，排除照 D-035 記 vendor-statement
   - (3) vendor-watch 由 C3 改，C2 不動
   - 產出：每份韌體 SBOM 都要有比對結果（受影響／不受影響／NOT_ASSESSED＋依據）並寫進報告；比不到的寫「資料庫沒有資料，以廠商公告為準」，不可以顯示成沒有漏洞
4. 代理規則（D-048）：同時最多 3 個（寫程式最多 2 個、驗證 1 個，兩者分開），整台 10 個；Sonnet 5.5，effort 用 high（解析不可信資料、判定邏輯）。開代理前看 uptime 與 free -g，1 分鐘負載 >12 或可用記憶體 <4 GB 不開。PR 的驗證由 C0 派，C2 只派 PR 前的預驗

### 第二台要準備的
- worktree：從 origin 重建三條分支 `wp3/amd-psp`（ebac3e9）、`wp3/csme-new`（61e8ef7）、`wp3/supplier-normalize`（8a960c0）
- 公開樣本：這台的 `$PUBLIC_IMAGES/bios/` 只有 Protectli v1.2.0 和 OVMF 的原始碼包。其他樣本都在這台的代理暫存資料夾裡，第二台要重新下載。網址、sha256、size 都在各分支的 `firmware/**/firmware.yml`，可用 `pipeline/firmware-fetch.sh <firmware.yml>... --out <目錄>` 下載核對：
  - main：`firmware/bios/dasharo-protectli-vp46xx-v1.2.0`、`intel-nuc11-patgl357-0059`、`ubuntu-ovmf-2024.02`，`firmware/vbios/*`，`firmware/sbom/dasharo-novacustom-ns5x-tgl-v1.6.0`
  - `wp3/csme-new`：`firmware/bios/novacustom-v540tu-mtl-v1.0.1`（32 MiB）
  - `wp3/amd-psp`：`firmware/bios/asus-prime-b550m-a-3404`（16.7 MB zip）
  - 只做過驗證、沒登記成樣本的檔案（網址和 sha256 寫在 `wp3/amd-psp` 的 `docs/notes/c2-amd-psp.md`）：ASRock B550 PG4 3.40、ASUS B650M-A 1807
- 依賴 C1：
  - `uefi_image.py` 的 Scan／scan_bytes／parse_fvs／Stop／MAX_*（已記入 C1 的對外介面約定）
  - `dt-verify` 的檢查名稱「弱點分析完成」「元件數」
  - `fetch_verify.py`（隨 M2 進 main）
  - gpu-firmware 對照表（隨 M2 進 main）

### 卡住／等決定
- 無待決定事項（AMD 的兩件已由 D-047 決定）
- 這台的代理暫存資料夾被安全檢查擋下沒刪，要使用者手動刪：`$AGENT_TMP/dumpling-tmp-c2-*` 共 21 個，`dumpling-tmp-c2` 本身是 STATUS 草稿，搬完再刪
- worktree `$AGENT_TMP/dumpling-wt-c2-amd`、`-csme`、`-norm` 等使用者確認後再刪
<!-- END C2 -->

<!-- BEGIN C3 -->
## C3 監控＋GitLab（WP2＋WP5）

- 目前在做：**暫停中**（2026-11-17 使用者決定：這禮拜暫停 dumpling 開發，資源移到 sca-center；等 C0 通知再恢復）。每日監控排程照常自動跑（WATCH_REAL_ISSUES on）；「上線第一天報告」取消，由 C0 自己看結果。沒有未推的改動、沒有開著的 PR、沒有代理與背景程序、暫存已清
- 之後（D-040）：有正式 Release（C0 通知；使用者還沒推 tag）→ 手動 `mode=real`＋`baseline=true`（先看 dry_run 報告有沒有 ATTENTION）→ 排程 dry_run 一天 → 回報「打開會開哪些 Issue」→ C0 設 WATCH_REAL_ISSUES=on
- 已合併：#32、#47、#49、#61、#69、#71、#72、#74、#84、#85、#91、#93、#94、#100、#101、#112、#116、#118、#121、#122、#124、#123、#126、#128、#129、#132、#133、#134、#143、#120、#144、#145
- M8：B1＋B2 已合併（#69）。GitLab 版（T-10、T-23）之後做
- C2 的 md_safe 要比照 md_text 處理 @ 與 HTML 實體：C2 來問時分享實作（C0 交辦）
- 代理（D-048）：目前 0 個；任務說明一律寫明 model sonnet＋effort，且不得以任何方式略過 hook
- 防 60 天停用：**下次人工檢查日期：2026-12-13**（`gh workflow view watch.yml`）
- 卡住／等決定：無（暫停中）。恢復後待辦：① 換 sca-center 乾淨版本時的儀表板／collect 修改（見下面「換乾淨版本時要改」，依賴 C1 的 scan-summary open_affected 計數）② GitLab 常駐 DT 開關要等 T-07（DT 專案前綴或 parent、dev 版本後綴、dev/* 保護）③ #205 之後第一次 pages run 應是 build success、deploy skipped（還沒核對）
- 開著的 PR：沒有（#209 已合併 c0421bf：GitLab 範本的常駐 DT 接線，每個 job 各一個開關、預設關閉，打開前要先完成 T-07）。#205 之後第一次 pages run：核對 build success、deploy skipped（併入上線第一天報告）
- 韌體進監控：C3 這邊全部合併；第一個 firmware-demo Release 已發布，dry_run 結果已交 C0、C2 核對一致
- 儀表板：#126、#129 已合併；T-12（死人開關）#133 已合併（GitLab 範本 when: manual，待內部驗證）

- 換乾淨版本時要改（sca-center 11-17 回覆：機器讀取的 4 個路徑不變，只改給人看的 Excel 檔名與客戶資料包資料夾名；zip 根目錄新增 manifest.json（格式版本＋每個用途對應的路徑）；已緩解不新增 analysis.state，CycloneDX 改為 exploitable＋response 含 workaround_available、detail 寫緩解措施，不再輸出 not_affected＋protected_by_mitigating_control；tools/cra 四支報告／VEX 程式凍結中）：① `pipeline/watch/collect.py` REPORT_MEMBERS／REPORT_REQUIRED：改成先讀 manifest.json、找不到才退回舊路徑，兩邊都要有測試 ② `pipeline/watch/csaf_draft.py` 用 collect 的成員表，跟著 ① 改 ③ `pipeline/dashboard/build.py` VEX 判定統計（state×justification）：不會出現 UNKNOWN，但已緩解的項目會從 not_affected／protected_by_mitigating_control 移到 exploitable，數字會變。**換版的必要條件（C0 11-17）**：換乾淨版本的同一個 PR 要把儀表板改成分開計數，exploitable 且 response 含 workaround_available 算「已緩解」，並加測試鎖住已緩解的項目不會算進「受影響、未處理」；不能晚於換版。sca-center #244 定案（C0 11-17 轉）：CycloneDX 已緩解＝exploitable＋response 只有 workaround_available＋detail＋屬性 sca-center:mitigation-status、沒有 justification；舊的 not_affected＋protected_by_mitigating_control 讀入時改寫並標 legacy_form、sca-center:vex-migrated；閘門 open_affected 多 blocking／mitigated／mitigated_undocumented，rows 仍含已緩解。**分開計數用 blocking 和 mitigated 判斷，不只看 state**；資料來源（C0 11-17 選 (a)）：**依賴 C1**，同一批裡在 scan-summary 每一層加 open_affected 的 blocking、mitigated、mitigated_undocumented 三個計數（release-meta 不放）；儀表板只讀這三個數字，缺的時候照實顯示 NOT_RUN，不自己從 VEX 推算
<!-- END C3 -->

<!-- BEGIN C4 -->
## C4 其他平台（WP7）

- 目前在做：**暫停**（2026-11-17 使用者決定這禮拜暫停 dumpling 的開發，資源移到 sca-center；等 C0 通知再恢復）
- 停在哪裡：
  - 第一階段的工作完成：T-14 全部完成（#199 常駐 DT 模式、#206 dt-smoke 的整合測試，都已合併）；收尾時需要的話配合重打 tag。
  - 審查：C2 的 T-04 #207（dt-session.sh 部分 OK，已合併）；C3 的 #209（範本的常駐 DT 接線，預設關閉；我已給 OK，等 C0 合併）。
  - M9：只有書面準備，沒有程式、沒有分支、沒有 PR。設計在 main 的 docs/references/m9-n1-design.md；讀碼筆記在本機 $AGENT_TMP/pr-draft/m9-notes.md
    （N3 用 sca-scan --dir、不改上游；N4 docker pull＋以 digest 為鍵的 cache、還原後重新核對；N6 自寫 machine-learning-model 元件＋aisbom 離線在沙箱；屬性照 D-072 用 inventory:）。
    恢復後的第一步：等 N2（C1 的來源層欄位與去重）對齊，再開 N3。
  - T-14 的後續（上線前必須決定，C0 已列）：T-07 的 DT 專案前綴或 parent、dev 的版本後綴；改名稱的位置在 dumpling 傳 --name／--version 的地方，不改上游 sca-scan。筆記在 $AGENT_TMP/pr-draft/t14-design.md。
- 分支／PR／commit：無進行中的 PR、無未推的 commit。本機 worktree：dumpling-wt-c4-vs（detached，main 4a63479）、dumpling-wt-c4-adapters（wp7/adapters，遠端分支已刪）、
  dumpling-wt-c4-platform-samples（wp7/platform-samples）；後兩個乾淨、沒有未推的修改，但有不在 main 裡的 commit（多半是 squash 合併的舊分支），沒有確認前不刪。
- 代理：0 個；背景程序：0 個（已確認）。
- 暫存：已刪 $AGENT_TMP/tmp/c4-*、dumpling-tmp-c4-{jcmp,reldraft,devrun,403,cve80920,dtsrc,truenas,verify-m6,verify28}、審查用的 worktree；保留 dumpling-tmp-c4-samples（STATUS 原稿）、dumpling-tmp-c4-venv（uv Python 3.12 的 venv，含 shellcheck-py 0.9.0）、pr-draft 的筆記。
- 403 紀錄：Release body 含 https 網址會 403（run 44040129677 兩次各 8 次 403，只拿掉 https:// 後 run 44051748503 成功；修正 #189、#201）。
- 卡住／等決定：無（暫停中）。缺口 19、7、20、22、23 排 M7。
<!-- END C4 -->
