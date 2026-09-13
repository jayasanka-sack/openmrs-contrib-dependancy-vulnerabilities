/**
 * Fetch every vulnerability report JSON file.
 *
 * Individual modules are loaded independently: a missing or malformed report
 * is skipped instead of failing the whole dashboard, and never surfaces as an
 * uncaught error.
 *
 * @returns {Promise<{reports: object[], failed: string[]}>}
 */
export async function fetchReports() {
  const reports = [
    "openmrs-core.json",
    "openmrs-module-addresshierarchy.json",
    "openmrs-module-attachments.json",
    "openmrs-module-authentication.json",
    "openmrs-module-bedmanagement.json",
    "openmrs-module-billing.json",
    "openmrs-module-calculation.json",
    "openmrs-module-cohort.json",
    "openmrs-module-emrapi.json",
    "openmrs-module-event.json",
    "openmrs-module-fhir2.json",
    "openmrs-module-htmlwidgets.json",
    "openmrs-module-idgen.json",
    "openmrs-module-legacyui.json",
    "openmrs-module-metadatamapping.json",
    "openmrs-module-o3forms.json",
    "openmrs-module-openconceptlab.json",
    "openmrs-module-ordertemplates.json",
    "openmrs-module-patientdocuments.json",
    "openmrs-module-patientflags.json",
    "openmrs-module-queue.json",
    "openmrs-module-referencedemodata.json",
    "openmrs-module-reportingrest.json",
    "openmrs-module-serialization.xstream.json",
    "openmrs-module-stockmanagement.json",
    "openmrs-module-webservices.rest.json",
    "openmrs-esm-fast-data-entry-app.json",
    "openmrs-esm-patient-chart.json",
    "openmrs-esm-patient-growth-chart-app.json",
    "openmrs-esm-patient-management.json",
    "openmrs-module-auditlogweb.json",
    "openmrs-module-authenticationui.json",
    "openmrs-module-coreapps.json",
    "openmrs-module-htmlformentry.json",
    "openmrs-module-htmlformentryui.json",
    "openmrs-module-querystore.json",
    "openmrs-module-reporting.json",
    "openmrs-module-chartsearchai.json",
    "openmrs-module-tasks.json",
    "openmrs-module-xforms.json",
  ];

  const results = await Promise.all(reports.map((report) => loadReport(report)));

  return {
    reports: results.filter((result) => result !== null),
    failed: reports.filter((_, index) => results[index] === null),
  };
}

/**
 * Load a single report, resolving to `null` if it cannot be read.
 */
async function loadReport(fileName) {
  try {
    const response = await fetch(`data/${fileName}`);
    if (!response.ok) {
      console.warn(
        `Skipping ${fileName}: request failed with status ${response.status}.`,
      );
      return null;
    }

    const report = await response.json();
    return { ...report, sourceFile: fileName };
  } catch (error) {
    console.warn(`Skipping ${fileName}: ${error.message}`);
    return null;
  }
}
