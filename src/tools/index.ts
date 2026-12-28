/**
 * Tools module - exports all tools
 */

// User tools
export { verifyToken, getUserInfo, getPackageInfo } from "./user/index.js";
export type { S4EUserInfo } from "./user/index.js";
export { USER_TOPICS } from "./user/topics.js";

// Help tools
export {
  getHelp,
  listTopics,
  resolveTopic,
  suggestTopic,
  ALL_TOPICS,
  TOPIC_CATEGORIES,
  TOPIC_DESCRIPTIONS,
} from "./help/index.js";
export type { HelpTopic } from "./help/index.js";

// Scan tools
export {
  startGroupScan,
  startFullScan,
  startLightScan,
  startCrawlerScan,
  startSingleScan,
  listScans,
  formatScanList,
  getScanActivityLogs,
  listSchedules,
  addSchedule,
  updateSchedule,
  disableSchedule,
  cancelGroupScan,
  getSlowMode,
  setSlowMode,
  getEmergencyStop,
  setEmergencyStop,
  cancelEmergencyStop,
  readableCronExpression,
  coerceUntilDate,
  SCAN_CATEGORY_SLUGS,
  SCAN_TOPICS,
} from "./scans/index.js";
export type {
  GroupScanParams,
  GroupScanResponse,
  ScanSlug,
  ScanCategory,
  SingleScanParams,
  SingleScanResponse,
  ListScansParams,
  ListScansResponse,
  ScanItem,
  ScanActivityLogEntry,
  ScheduleRow,
  ScheduleListResponse,
  SlowModeValue,
  EmergencyStopValue,
  EmergencyStopAsset,
} from "./scans/index.js";

export { sendFindingEmail, createShareableLink } from "./mail/index.js";
export type { ShareableLinkResult } from "./mail/index.js";
export { sendIntegrationMessage } from "./integrate/index.js";
export type { IntegrationChannel } from "./integrate/index.js";

// Asset tools
export {
  listAssets,
  getAssetDetail,
  addAssets,
  checkAssetOwnership,
  checkAssetType,
  getTagsWithAssetIds,
  assignAssetTag,
  unassignAssetTag,
  updateAssetScanCategories,
  updateAssetDescription,
  changePremiumStatus,
  deleteAssets,
  formatAssetList,
  QUERY_FIELD_HINT,
  ASSET_TOPICS,
  ASSET_DESCRIPTION_MIN_LENGTH,
  ASSET_DESCRIPTION_MAX_LENGTH,
} from "./assets/index.js";
export type {
  S4EAsset,
  AssetListResponse,
  ListAssetsParams,
  GetAssetDetailParams,
  AssetDetailResponse,
  AssetType,
  AddAssetsParams,
  AddAssetsResponse,
  CheckAssetOwnershipParams,
  CheckAssetOwnershipResponse,
  CheckAssetTypeParams,
  CheckAssetTypeResponse,
  AssetTagItem,
  ListAssetTagsParams,
  AssignAssetTagParams,
  UnassignAssetTagParams,
  AssetTagMutationResponse,
  ScanCategoryStatus,
  UpdateScanCategoriesParams,
  UpdateAssetDescriptionParams,
  ChangePremiumStatusParams,
  ChangePremiumStatusResponse,
  DeleteAssetsParams,
  DeleteAssetsResponse,
} from "./assets/index.js";

// Crawler tools
export {
  getCrawlerSettings,
  addExcludedUrls,
  addIncludedUrls,
  removeExcludedUrls,
  removeIncludedUrls,
  updateEnrichmentSetting,
  getAuthSession,
  updateCrawlerHeader,
  listCrawledUrls,
  getExtensionSurfaceStats,
  getMonthlyTotalUrl,
  getMonthlyUniqueRequest,
  formatCrawlerSettings,
  CRAWLER_TOPICS,
} from "./crawler/index.js";
export { HTTP_METHODS } from "./crawler/types.js";
export type { HttpMethod, ListCrawledUrlsParams, CrawledUrlRow } from "./crawler/types.js";

// Threat intelligence
export {
  listThreatIntelligence,
  compactThreatRows,
  THREAT_INTELLIGENCE_SLUGS,
  THREAT_INTELLIGENCE_STATUS,
} from "./threatintelligence/index.js";
export type {
  ListThreatIntelligenceParams,
  ThreatIntelligenceRow,
} from "./threatintelligence/index.js";
export type {
  CrawlerSettings,
  GetCrawlerSettingsParams,
  CrawlerSettingsResponse,
  AddExcludedUrlsParams,
  AddIncludedUrlsParams,
  UpdateCrawlerHeaderParams,
  CrawlerUrlResponse,
  CrawlerHeaderResponse,
} from "./crawler/index.js";

// Report tools
export {
  getVulnerabilities,
  getFindingOutput,
  getSeveritySummary,
  exportReport,
  exportReportBinary,
  getReportHistory,
  listFindingStatuses,
  updateFindingStatus,
  formatVulnerabilityList,
  formatSeveritySummary,
  REPORT_TOPICS,
  SEVERITY_LABELS,
  REPORT_STATUS_LABELS,
  SCAN_CATEGORY_LABELS,
} from "./reports/index.js";
export type {
  VulnerabilityReport,
  VulnerabilityListResponse,
  GetVulnerabilitiesParams,
  SeveritySummary,
  ExportReportParams,
  ExportReportResponse,
  ExportFormat,
  Severity,
  ReportStatus,
  ScanCategorySlug,
  ReportHistoryParams,
  ReportHistoryResponse,
  ReportHistoryEntry,
  FindingStatusName,
  FindingStatusNamesResponse,
  UpdateFindingStatusParams,
  UpdateFindingStatusResponse,
  UpdateFindingStatusItem,
} from "./reports/index.js";

// Risk tools
export {
  getAssetRiskScoreV2,
  listRiskyAssets,
} from "./risk/index.js";
export type {
  AssetRiskItem,
  AssetRiskParameters,
  AssetRiskScoreV2Response,
  GetAssetRiskScoreV2Params,
  RiskyAssetsResponse,
  ListRiskyAssetsParams,
} from "./risk/index.js";

// Action tools
export {
  listActionsCatalog,
  listMyActions,
  assignAction,
  triggerAction,
  deleteAction,
  updateAction,
  getActionOutput,
  listActionRuns,
  formatActionCatalog,
  formatMyActions,
  formatActionRuns,
  normalizeSuggestedCustomParameters,
  validateActionCustomParameters,
  maskCustomParametersForPreview,
  matchActions,
  requireExactCatalogAction,
  requireExactAssignedOrCatalogAction,
  ACTION_TOPICS,
  ACTION_STATUS_LABELS,
  ACTION_OUTPUT_STATUS_LABELS,
} from "./action/index.js";
export type {
  ActionCatalogItem,
  ActionListResponse,
  ListActionsParams,
  ActionAssignmentItem,
  ActionListMyResponse,
  ListMyActionsParams,
  ActionAssignmentStatus,
  AssignActionParams,
  TriggerActionParams,
  TriggerActionResponse,
  DeleteActionParams,
  UpdateActionParams,
  ActionOutputStatus,
  ActionOutputItem,
  GetActionOutputParams,
  ListActionRunsParams,
  ActionRunsResponse,
} from "./action/index.js";

// Dashboard tools
export {
  getScanHistoryGroup,
  getScanHistorySingle,
  getCrawlerHistory,
  getOpenPorts,
  getMonthlyStats,
  getMonthlyTotalStats,
  getScanTerminal,
  getTimelineList,
  getActiveTimeline,
  isPortChangeEvent,
  resolveTimelineWindow,
  TIMELINE_MAX_SPAN_MS,
  getCombinedScanHistory,
  getUserRiskScore,
  formatScanHistory,
  formatGroupScanHistory,
  formatOpenPorts,
  formatSecuritySummary,
  DASHBOARD_TOPICS,
  SCAN_STATUS_LABELS,
  GROUP_SCAN_STATUS_LABELS,
  SCAN_TYPE_LABELS,
} from "./dashboard/index.js";
export type {
  ScanHistoryItem,
  ScanHistoryResponse,
  GetScanHistoryParams,
  OpenPort,
  SecuritySummary,
  DashboardStats,
  ScanStatus,
  GroupScanStatus,
  ScanType,
  UserRiskEntry,
  UserRiskScoreResponse,
  AssetRiskDetail,
} from "./dashboard/index.js";

// Service tools
export {
  listServices,
  countServicesByPort,
  countServicesByProtocol,
  setServiceScanEnabled,
  formatServiceList,
  formatPortCounts,
  formatProtocolCounts,
  SERVICE_TOPICS,
} from "./services/index.js";
export type {
  PresenceState,
  ListServicesParams,
  ServiceItem,
  CountServicesByPortParams,
  ServicePortCount,
  CountServicesByProtocolParams,
  ServiceProtocolCount,
  ServiceListResponse,
  SetServiceScanEnabledParams,
  SetServiceScanEnabledResponse,
} from "./services/index.js";

// Technology tools
export {
  getTechnologies,
  getTechnologyAssets,
  getTechnologyCves,
  getTechnologyTags,
} from "./technology/index.js";
export type {
  TechnologyListParams,
  TechnologyRow,
  TechnologyListResponse,
  CveRow,
  CveListResponse,
} from "./technology/types.js";
