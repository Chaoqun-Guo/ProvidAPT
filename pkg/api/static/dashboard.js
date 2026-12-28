// Dashboard refresh loop.
let refreshInFlight = false;

async function refresh() {
  if (refreshInFlight) return;
  refreshInFlight = true;
  try {
    const now = new Date();
    setText('refreshInfo', 'Updated: ' + now.toLocaleTimeString());
    await Promise.all([loadStatus(), loadHealth(), loadControlOverview(), loadSupportBundles(), loadBackups(), loadUpgradeStatus(), loadPolicies(), loadAlertWorkflow(), loadDeliveries(), loadCompliance(), loadGroundTruth()]);
    loadOperationsSummary();
    classifyDashboardButtons();
    normalizeDashboardPanels();
    scheduleDashboardMasonry();
  } finally {
    refreshInFlight = false;
  }
}

window.addEventListener('resize', scheduleDashboardMasonry);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) refresh();
});

migrateDashboardLayoutStorage();
initializePanelLayout();
installInteractionFeedback();
installProtectedAPILinkHandler();
refresh();
setInterval(() => {
  if (!document.hidden) refresh();
}, 5000);
