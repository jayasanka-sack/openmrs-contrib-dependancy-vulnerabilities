/**
 * Fetch the vulnerability report JSON files.
 * Returns an array of parsed JSON objects.
 * Reports that fail to load are skipped, so one
 * missing or broken report does not break the dashboard.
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

  const responses = await Promise.all(
    reports.map((report) =>
      fetch(`data/${report}`)
        .then((r) => (r.ok ? r.json() : null))
        .catch(() => null),
    ),
  );

  return responses.filter((report) => report !== null);
}
