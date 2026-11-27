/* ==========================================================================
   Cloud Data Leak Detector — Interactive Logic (dld_dash.js)
   Hooks directly into semantic dld_dash.html without changing HTML structure
   ========================================================================== */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Initial Dataset (mirrors Python Presidio + Regex output structure)
  let scannedFiles = [
    {
      fileName: "customers_export_2026.csv",
      fileSize: "428 KB",
      source: "AWS S3 (prod-backups-2026)",
      isPublic: true,
      aclAudit: "Bucket ACL grants READ to AllUsers.",
      findings: [
        { type: "EMAIL_ADDRESS", engine: "Presidio", confidence: 0.98, line: 14, masked: "s***@company.iq" },
        { type: "PHONE_NUMBER", engine: "Presidio", confidence: 0.91, line: 14, masked: "+964-770-***-4412" },
        { type: "EMAIL_ADDRESS", engine: "Presidio", confidence: 0.96, line: 29, masked: "m***@gmail.com" },
        { type: "PHONE_NUMBER", engine: "Presidio", confidence: 0.88, line: 29, masked: "+964-780-***-9031" }
      ]
    },
    {
      fileName: ".env.production",
      fileSize: "4.2 KB",
      source: "Google Cloud Storage (app-configs)",
      isPublic: true,
      aclAudit: "IAM Policy includes allUsers with objectViewer role.",
      findings: [
        { type: "PASSWORD", engine: "Regex", confidence: 1.00, line: 6, masked: "DB_PASSWORD=************" },
        { type: "API_KEY", engine: "Regex", confidence: 1.00, line: 11, masked: "AWS_ACCESS_KEY=AKIA************" },
        { type: "PASSWORD", engine: "Regex", confidence: 0.95, line: 15, masked: "SMTP_PASS=**********" }
      ]
    },
    {
      fileName: "backend_deploy_notes.docx",
      fileSize: "112 KB",
      source: "Azure Blob Storage (internal-docs)",
      isPublic: false,
      aclAudit: "Private container (Authentication required).",
      findings: [
        { type: "PASSWORD", engine: "Regex", confidence: 0.97, line: 42, masked: "admin_password: **********" },
        { type: "EMAIL_ADDRESS", engine: "Presidio", confidence: 0.92, line: 45, masked: "d***@org.net" }
      ]
    },
    {
      fileName: "hr_directory_staff.pdf",
      fileSize: "1.4 MB",
      source: "AWS S3 (hr-records-private)",
      isPublic: false,
      aclAudit: "Private bucket (Block Public Access enabled).",
      findings: [
        { type: "EMAIL_ADDRESS", engine: "Presidio", confidence: 0.95, line: 3, masked: "a***@university.edu" },
        { type: "PHONE_NUMBER", engine: "Presidio", confidence: 0.84, line: 3, masked: "+964-750-***-1120" },
        { type: "PHONE_NUMBER", engine: "Presidio", confidence: 0.65, line: 8, masked: "+964-771-***-7782" }
      ]
    },
    {
      fileName: "public_banner_assets.json",
      fileSize: "18 KB",
      source: "AWS S3 (prod-backups-2026)",
      isPublic: true,
      aclAudit: "File is publicly readable, but no PII or credentials were detected.",
      findings: []
    },
    {
      fileName: "system_architecture_v2.pdf",
      fileSize: "890 KB",
      source: "S3-Compatible (MinIO / R2)",
      isPublic: false,
      aclAudit: "File is private and clean.",
      findings: []
    }
  ];

  // 2. Cache DOM Elements
  const scanForm = document.getElementById("scan-form");
  const cloudProviderSelect = document.getElementById("cloud-provider");
  const bucketPathInput = document.getElementById("bucket-path");
  const sampleFilesInput = document.getElementById("sample-files");
  const confidenceSlider = document.getElementById("confidence-threshold");
  const confidenceOutput = document.querySelector('output[for="confidence-threshold"]');
  const progressEl = document.getElementById("scan-progress");
  const statusTextEl = document.querySelector('section[aria-labelledby="scan-config-heading"] > p span');

  const kpiStrongs = document.querySelectorAll('section[aria-labelledby="kpi-heading"] tbody td strong');
  const categoryRows = document.querySelectorAll('section[aria-labelledby="analytics-heading"] tbody tr');
  const riskListItems = document.querySelectorAll('section[aria-labelledby="analytics-heading"] ul li');

  const filterForm = document.getElementById("filter-form");
  const searchInput = document.getElementById("search-query");
  const riskFilterSelect = document.getElementById("risk-filter");
  const publicOnlyCheckbox = document.getElementById("public-only");
  const findingsTbody = document.querySelector('section[aria-labelledby="findings-heading"] > table tbody');
  const exportCsvBtn = document.getElementById("export-csv-btn");

  // 3. Risk Calculation Matrix
  function computeRiskLevel(isPublic, validFindings) {
    const hasSecrets = validFindings.some(f => f.type === "PASSWORD" || f.type === "API_KEY");
    const hasSensitive = validFindings.length > 0;

    if (isPublic && hasSensitive) return "Critical";
    if (!isPublic && hasSecrets) return "High";
    if (!isPublic && hasSensitive) return "Medium";
    if (isPublic && !hasSensitive) return "Low";
    return "Safe";
  }

  // 4. Masking Helper for Uploaded Local Files
  function maskValue(raw, type) {
    if (type === "EMAIL_ADDRESS") {
      const [user, domain] = raw.split("@");
      return `${user[0]}***@${domain || "***"}`;
    }
    if (type === "PHONE_NUMBER") {
      return raw.slice(0, 6) + "-***-" + raw.slice(-4);
    }
    if (type === "PASSWORD") {
      const parts = raw.split(/[:=]/);
      return `${parts[0]}=************`;
    }
    if (type === "API_KEY") {
      return raw.slice(0, 4) + "************";
    }
    return "********";
  }

  // 5. Client-Side Regex Scanner (scans real text files if uploaded in browser)
  function scanTextContent(text) {
    const results = [];
    const lines = text.split(/\r?\n/);

    const patterns = [
      { type: "EMAIL_ADDRESS", engine: "Presidio/Regex", confidence: 0.96, regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g },
      { type: "PHONE_NUMBER", engine: "Presidio/Regex", confidence: 0.88, regex: /(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g },
      { type: "PASSWORD", engine: "Regex", confidence: 0.99, regex: /(?:password|passwd|pwd|secret|smtp_pass|db_password)\s*[:=]\s*['"]?([^\s'"]+)/gi },
      { type: "API_KEY", engine: "Regex", confidence: 1.00, regex: /(?:AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,})/g }
    ];

    lines.forEach((lineText, idx) => {
      patterns.forEach(rule => {
        const matches = lineText.match(rule.regex);
        if (matches) {
          matches.forEach(match => {
            results.push({
              type: rule.type,
              engine: rule.engine,
              confidence: rule.confidence,
              line: idx + 1,
              masked: maskValue(match, rule.type)
            });
          });
        }
      });
    });

    return results;
  }

  // 6. Main Render Function (updates KPIs, Meters, Risk Summary, and Table)
  function renderDashboard() {
    const threshold = parseFloat(confidenceSlider.value);
    const searchQuery = searchInput.value.trim().toLowerCase();
    const riskFilter = riskFilterSelect.value.toLowerCase();
    const publicOnly = publicOnlyCheckbox.checked;

    // Evaluate each file against current confidence threshold
    const evaluatedFiles = scannedFiles.map(file => {
      const validFindings = file.findings.filter(f => f.confidence >= threshold);
      const riskLevel = computeRiskLevel(file.isPublic, validFindings);
      return { ...file, validFindings, riskLevel };
    });

    // Update KPI Cards
    const totalFiles = evaluatedFiles.length;
    const exposedFiles = evaluatedFiles.filter(f => f.isPublic).length;
    const totalLeaks = evaluatedFiles.reduce((sum, f) => sum + f.validFindings.length, 0);
    const criticalFiles = evaluatedFiles.filter(f => f.riskLevel === "Critical").length;

    if (kpiStrongs.length === 4) {
      kpiStrongs[0].textContent = totalFiles;
      kpiStrongs[1].textContent = exposedFiles;
      kpiStrongs[2].textContent = totalLeaks;
      kpiStrongs[3].textContent = criticalFiles;
    }

    // Update Leak Categories Table & <meter> elements
    const categoryKeys = ["EMAIL_ADDRESS", "PHONE_NUMBER", "PASSWORD", "API_KEY"];
    const counts = { EMAIL_ADDRESS: 0, PHONE_NUMBER: 0, PASSWORD: 0, API_KEY: 0 };

    evaluatedFiles.forEach(file => {
      file.validFindings.forEach(item => {
        if (counts[item.type] !== undefined) counts[item.type]++;
      });
    });

    const maxMeter = Math.max(totalLeaks, 1);
    categoryRows.forEach((row, index) => {
      const key = categoryKeys[index];
      if (!key) return;
      const count = counts[key];
      const countCell = row.cells[2];
      const meterEl = row.cells[3].querySelector("meter");

      if (countCell) countCell.textContent = count;
      if (meterEl) {
        meterEl.max = maxMeter;
        meterEl.value = count;
        meterEl.textContent = `${count} of ${totalLeaks}`;
      }
    });

    // Update Risk Level Summary List
    const riskTotals = { Critical: 0, High: 0, Medium: 0, Low: 0, Safe: 0 };
    evaluatedFiles.forEach(f => {
      if (riskTotals[f.riskLevel] !== undefined) riskTotals[f.riskLevel]++;
    });

    const riskLabels = [
      { key: "Critical", title: "Critical (Public + Sensitive Data):" },
      { key: "High", title: "High (Private + Passwords/API Keys):" },
      { key: "Medium", title: "Medium (Private + PII Only):" },
      { key: "Low", title: "Low (Public + No Sensitive Data):" },
      { key: "Safe", title: "Safe (Private + Clean):" }
    ];

    riskListItems.forEach((li, idx) => {
      const item = riskLabels[idx];
      if (!item) return;
      const c = riskTotals[item.key];
      li.innerHTML = `<strong>${item.title}</strong> ${c} ${c === 1 ? "file" : "files"}`;
    });

    // Filter Table Rows
    const filteredFiles = evaluatedFiles.filter(file => {
      if (publicOnly && !file.isPublic) return false;
      if (riskFilter !== "all" && file.riskLevel.toLowerCase() !== riskFilter) return false;
      if (searchQuery) {
        const matchName = file.fileName.toLowerCase().includes(searchQuery);
        const matchSource = file.source.toLowerCase().includes(searchQuery);
        const matchLeak = file.validFindings.some(f => f.type.toLowerCase().includes(searchQuery));
        if (!matchName && !matchSource && !matchLeak) return false;
      }
      return true;
    });

    // Render Table Body
    if (filteredFiles.length === 0) {
      findingsTbody.innerHTML = `
        <tr>
          <td colspan="6">No scanned files match the current filter criteria.</td>
        </tr>
      `;
      return;
    }

    findingsTbody.innerHTML = filteredFiles.map(file => {
      // Summarize leak counts by type
      const typeCounts = {};
      file.validFindings.forEach(f => {
        typeCounts[f.type] = (typeCounts[f.type] || 0) + 1;
      });
      const leakSummary = Object.keys(typeCounts).length > 0
        ? Object.entries(typeCounts).map(([t, c]) => `${t} (${c})`).join(", ")
        : "None";

      const riskHTML = ["Critical", "High", "Medium"].includes(file.riskLevel)
        ? `<strong>${file.riskLevel}</strong>`
        : file.riskLevel;

      const summaryText = file.validFindings.length > 0
        ? `Inspect ${file.validFindings.length} ${file.validFindings.length === 1 ? "Leak" : "Leaks"}`
        : "View Audit Note";

      const findingsListHTML = file.validFindings.length > 0
        ? `<ul>${file.validFindings.map(item => `
            <li>Line ${item.line} — <code>${item.type}</code> (${item.engine}, ${Math.round(item.confidence * 100)}%): <code>${escapeHTML(item.masked)}</code></li>
          `).join("")}</ul>`
        : "";

      return `
        <tr>
          <td><strong>${escapeHTML(file.fileName)}</strong><br /><small>${escapeHTML(file.fileSize)}</small></td>
          <td>${escapeHTML(file.source)}</td>
          <td>${file.isPublic ? "Public (Exposed)" : "Private"}</td>
          <td>${escapeHTML(leakSummary)}</td>
          <td>${riskHTML}</td>
          <td>
            <details>
              <summary>${summaryText}</summary>
              <p><strong>ACL Audit:</strong> ${escapeHTML(file.aclAudit)}</p>
              ${findingsListHTML}
            </details>
          </td>
        </tr>
      `;
    }).join("");
  }

  function escapeHTML(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // 7. Event Listeners

  // Update bucket placeholder when provider changes
  cloudProviderSelect.addEventListener("change", () => {
    const examples = {
      aws_s3: "prod-backups-2026",
      gcs: "gs://company-datalake-exports",
      azure_blob: "https://acct.blob.core.windows.net/logs",
      s3_compatible: "minio-local-bucket",
      local: "./sample_test_files/"
    };
    bucketPathInput.value = examples[cloudProviderSelect.value] || "";
  });

  // Live confidence threshold updates
  confidenceSlider.addEventListener("input", () => {
    confidenceOutput.textContent = parseFloat(confidenceSlider.value).toFixed(2);
    renderDashboard();
  });

  // Live filter events
  filterForm.addEventListener("submit", e => e.preventDefault());
  searchInput.addEventListener("input", renderDashboard);
  riskFilterSelect.addEventListener("change", renderDashboard);
  publicOnlyCheckbox.addEventListener("change", renderDashboard);

  // Handle Scan Submission (scans uploaded local files OR simulates cloud bucket scan)
  scanForm.addEventListener("submit", async (e) => {
    e.preventDefault();

    const providerLabel = cloudProviderSelect.options[cloudProviderSelect.selectedIndex].text;
    const bucketName = bucketPathInput.value.trim() || "default-bucket";
    const uploadedFiles = Array.from(sampleFilesInput.files || []);

    // Animate <progress> bar
    progressEl.value = 15;
    statusTextEl.textContent = `Connecting to ${providerLabel} (${bucketName})...`;

    await new Promise(r => setTimeout(r, 250));
    progressEl.value = 55;
    statusTextEl.textContent = "Auditing bucket ACLs & running Presidio + Regex engine...";

    if (uploadedFiles.length > 0) {
      // Actually read and scan user-selected local files in browser
      for (const file of uploadedFiles) {
        const text = await file.text();
        const findings = scanTextContent(text);
        const sizeKB = Math.max(1, Math.round(file.size / 1024)) + " KB";

        scannedFiles.unshift({
          fileName: file.name,
          fileSize: sizeKB,
          source: `Local Upload (${bucketName})`,
          isPublic: false,
          aclAudit: "Uploaded locally via browser file selector.",
          findings
        });
      }
      sampleFilesInput.value = "";
    } else {
      // Simulate discovering a newly exposed cloud object
      const index = scannedFiles.length + 1;
      scannedFiles.unshift({
        fileName: `cloud_dump_${index}.env`,
        fileSize: "14 KB",
        source: `${providerLabel} (${bucketName})`,
        isPublic: true,
        aclAudit: "Public read access enabled via bucket policy.",
        findings: [
          { type: "EMAIL_ADDRESS", engine: "Presidio", confidence: 0.97, line: 2, masked: "ops***@cloud-project.io" },
          { type: "PASSWORD", engine: "Regex", confidence: 1.00, line: 4, masked: "ROOT_PASSWORD=************" },
          { type: "PHONE_NUMBER", engine: "Presidio", confidence: 0.89, line: 7, masked: "+964-771-***-3390" }
        ]
      });
    }

    await new Promise(r => setTimeout(r, 250));
    progressEl.value = 100;
    statusTextEl.textContent = `Completed (${scannedFiles.length} files scanned)`;
    renderDashboard();
  });

  // Export CSV Audit Report
  exportCsvBtn.addEventListener("click", () => {
    const threshold = parseFloat(confidenceSlider.value);
    const headers = ["File Name", "File Size", "Cloud Source", "Exposure Status", "Risk Level", "Total Leaks", "Detected Types"];

    const rows = scannedFiles.map(file => {
      const valid = file.findings.filter(f => f.confidence >= threshold);
      const risk = computeRiskLevel(file.isPublic, valid);
      const types = [...new Set(valid.map(f => f.type))].join("; ") || "None";

      return [
        `"${file.fileName}"`,
        `"${file.fileSize}"`,
        `"${file.source}"`,
        file.isPublic ? "Public (Exposed)" : "Private",
        risk,
        valid.length,
        `"${types}"`
      ].join(",");
    });

    const csvBlob = new Blob([[headers.join(","), ...rows].join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(csvBlob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "cloud_leak_audit_report.csv";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  });

  // Initial render
  renderDashboard();
});