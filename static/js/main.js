document.addEventListener('DOMContentLoaded', () => {
    const urlForm = document.getElementById('urlForm');
    const urlInput = document.getElementById('urlInput');
    const scanBtn = document.getElementById('scanBtn');
    const btnText = scanBtn.querySelector('.btn-text');
    const btnLoader = scanBtn.querySelector('.btn-loader');
    
    const scanningState = document.getElementById('scanningState');
    const progressFill = document.getElementById('progressFill');
    const scanLogText = document.getElementById('scanLogText');
    const resultsDashboard = document.getElementById('resultsDashboard');

    const verdictBadge = document.getElementById('verdictBadge');
    const verdictIcon = document.getElementById('verdictIcon');
    const verdictText = document.getElementById('verdictText');
    const targetUrlDisplay = document.getElementById('targetUrlDisplay');
    const scoreValue = document.getElementById('scoreValue');
    const gaugeFill = document.getElementById('gaugeFill');
    const riskLevelTag = document.getElementById('riskLevelTag');
    const analysisTime = document.getElementById('analysisTime');

    const domainVal = document.getElementById('domainVal');
    const registrarVal = document.getElementById('registrarVal');
    const createdVal = document.getElementById('createdVal');
    const expiresVal = document.getElementById('expiresVal');

    const featureGrid = document.getElementById('featureGrid');
    const filterTabs = document.querySelectorAll('.filter-tab');
    const copyReportBtn = document.getElementById('copyReportBtn');
    const resetScanBtn = document.getElementById('resetScanBtn');

    let currentScanData = null;

    // Preset Chips Listener
    document.querySelectorAll('.chip-item').forEach(chip => {
        chip.addEventListener('click', (e) => {
            e.preventDefault();
            const targetUrl = chip.getAttribute('data-url');
            urlInput.value = targetUrl;
            runScan(targetUrl);
        });
    });

    // Form Listener
    urlForm.addEventListener('submit', (e) => {
        e.preventDefault();
        const url = urlInput.value.trim();
        if (url) {
            runScan(url);
        }
    });

    const scanningUrlText = document.getElementById('scanningUrlText');
    const scanPercentText = document.getElementById('scanPercentText');
    const step1 = document.getElementById('step1');
    const step2 = document.getElementById('step2');
    const step3 = document.getElementById('step3');
    const step4 = document.getElementById('step4');

    function resetScanSteps() {
        step1.className = 'step-item';
        step1.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin step-icon"></i> SSL & Protocol Encryption';
        
        step2.className = 'step-item pending';
        step2.innerHTML = '<i class="fa-regular fa-circle step-icon"></i> WHOIS & Domain Age Verification';
        
        step3.className = 'step-item pending';
        step3.innerHTML = '<i class="fa-regular fa-circle step-icon"></i> HTML Form & Anchor Inspection';
        
        step4.className = 'step-item pending';
        step4.innerHTML = '<i class="fa-regular fa-circle step-icon"></i> GradientBoosting AI Classification';

        progressFill.style.width = '15%';
        scanPercentText.textContent = '15%';
    }

    // Main Scan Execution
    async function runScan(targetUrl) {
        resultsDashboard.classList.add('hidden');
        resetScanSteps();
        
        let displayDomain = targetUrl.replace(/^https?:\/\//i, '').split('/')[0];
        scanningUrlText.textContent = `Analyzing ${displayDomain}...`;
        
        scanningState.classList.remove('hidden');
        btnText.classList.add('hidden');
        btnLoader.classList.remove('hidden');
        scanBtn.disabled = true;

        let step = 1;
        const stepInterval = setInterval(() => {
            step++;
            if (step === 2) {
                step1.className = 'step-item done';
                step1.innerHTML = '<i class="fa-solid fa-circle-check step-icon"></i> SSL & Protocol Encryption';
                step2.className = 'step-item';
                step2.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin step-icon"></i> WHOIS & Domain Age Verification';
                progressFill.style.width = '40%';
                scanPercentText.textContent = '40%';
                scanLogText.textContent = 'Querying WHOIS records...';
            } else if (step === 3) {
                step2.className = 'step-item done';
                step2.innerHTML = '<i class="fa-solid fa-circle-check step-icon"></i> WHOIS & Domain Age Verification';
                step3.className = 'step-item';
                step3.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin step-icon"></i> HTML Form & Anchor Inspection';
                progressFill.style.width = '70%';
                scanPercentText.textContent = '70%';
                scanLogText.textContent = 'Evaluating 30 ML vectors...';
            } else if (step === 4) {
                step3.className = 'step-item done';
                step3.innerHTML = '<i class="fa-solid fa-circle-check step-icon"></i> HTML Form & Anchor Inspection';
                step4.className = 'step-item';
                step4.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin step-icon"></i> GradientBoosting AI Classification';
                progressFill.style.width = '90%';
                scanPercentText.textContent = '90%';
                scanLogText.textContent = 'Running ML classifier...';
            }
        }, 180);

        try {
            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: targetUrl })
            });

            const data = await response.json();
            clearInterval(stepInterval);

            // Complete all checklist steps
            step1.className = 'step-item done';
            step1.innerHTML = '<i class="fa-solid fa-circle-check step-icon"></i> SSL & Protocol Encryption';
            step2.className = 'step-item done';
            step2.innerHTML = '<i class="fa-solid fa-circle-check step-icon"></i> WHOIS & Domain Age Verification';
            step3.className = 'step-item done';
            step3.innerHTML = '<i class="fa-solid fa-circle-check step-icon"></i> HTML Form & Anchor Inspection';
            step4.className = 'step-item done';
            step4.innerHTML = '<i class="fa-solid fa-circle-check step-icon"></i> GradientBoosting AI Classification';

            progressFill.style.width = '100%';
            scanPercentText.textContent = '100%';

            setTimeout(() => {
                scanningState.classList.add('hidden');
                btnText.classList.remove('hidden');
                btnLoader.classList.add('hidden');
                scanBtn.disabled = false;

                if (data.status === 'success') {
                    currentScanData = data;
                    renderResults(data);
                } else {
                    alert(data.message || "Failed to analyze URL.");
                }
            }, 200);

        } catch (err) {
            clearInterval(stepInterval);
            scanningState.classList.add('hidden');
            btnText.classList.remove('hidden');
            btnLoader.classList.add('hidden');
            scanBtn.disabled = false;
            alert("Network request error. Please try again.");
        }
    }

    // Render Results
    function renderResults(data) {
        resultsDashboard.classList.remove('hidden');
        targetUrlDisplay.textContent = data.url;

        // Verdict Badge
        if (data.verdict === 'SAFE') {
            verdictBadge.className = 'verdict-pill verdict-safe';
            verdictIcon.className = 'fa-solid fa-shield-check';
            verdictText.textContent = `SAFE URL (${data.safe_pct}%)`;
        } else {
            verdictBadge.className = 'verdict-pill verdict-danger';
            verdictIcon.className = 'fa-solid fa-triangle-exclamation';
            verdictText.textContent = `PHISHING SUSPECTED (${data.unsafe_pct}%)`;
        }

        // Gauge Meter (total dasharray 126)
        scoreValue.textContent = `${data.safe_pct}%`;
        const dashOffset = 126 - (126 * (data.safe_pct / 100));
        gaugeFill.style.strokeDashoffset = dashOffset;
        gaugeFill.style.stroke = data.verdict === 'SAFE' ? '#10b981' : '#ef4444';

        // Risk Level
        riskLevelTag.textContent = `${data.risk_level} RISK`;
        riskLevelTag.className = `risk-badge risk-${data.risk_level.toLowerCase()}`;
        analysisTime.textContent = `${data.execution_time_ms} ms`;

        // Domain Telemetry
        domainVal.textContent = data.domain || 'N/A';
        registrarVal.textContent = data.whois?.registrar || 'Unknown / Hidden';
        createdVal.textContent = data.whois?.creation_date || 'N/A';
        expiresVal.textContent = data.whois?.expiration_date || 'N/A';

        // Render Features
        renderFeatures(data.features, 'all');

        // Scroll to results
        resultsDashboard.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    // Render Feature Matrix
    function renderFeatures(features, filter) {
        featureGrid.innerHTML = '';

        features.forEach(feat => {
            if (filter !== 'all' && feat.status !== filter) return;

            const item = document.createElement('div');
            item.className = 'matrix-item';

            let pillClass = 'p-pass';
            if (feat.status === 'WARN') pillClass = 'p-warn';
            if (feat.status === 'FAIL') pillClass = 'p-fail';

            item.innerHTML = `
                <div>
                    <h5>${feat.title}</h5>
                    <p>${feat.description}</p>
                </div>
                <span class="pill-status ${pillClass}">${feat.status}</span>
            `;

            featureGrid.appendChild(item);
        });
    }

    // Filter Listener
    filterTabs.forEach(tab => {
        tab.addEventListener('click', () => {
            filterTabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            const filter = tab.getAttribute('data-filter');
            if (currentScanData) {
                renderFeatures(currentScanData.features, filter);
            }
        });
    });

    // Reset Listener
    resetScanBtn.addEventListener('click', () => {
        resultsDashboard.classList.add('hidden');
        urlInput.value = '';
        urlInput.focus();
    });

    // Copy Report Listener
    copyReportBtn.addEventListener('click', () => {
        if (!currentScanData) return;
        const report = `SAFELINK. SECURITY REPORT
URL: ${currentScanData.url}
Verdict: ${currentScanData.verdict} (${currentScanData.safe_pct}% Safety Confidence)
Risk Level: ${currentScanData.risk_level}
Domain: ${currentScanData.domain}
Scan Latency: ${currentScanData.execution_time_ms} ms
Timestamp: ${new Date().toISOString()}`;

        navigator.clipboard.writeText(report).then(() => {
            const orig = copyReportBtn.innerHTML;
            copyReportBtn.innerHTML = '<i class="fa-solid fa-check"></i> Copied!';
            setTimeout(() => {
                copyReportBtn.innerHTML = orig;
            }, 2000);
        });
    });
});
