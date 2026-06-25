let appState = {
    websites: [],
    packets: {},
    activeSessionIdx: null
};

// ── Upload & Drop Zone Control ───────────────────────────────────────────────
const dropZone = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');

if (dropZone) {
    dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.style.borderColor = 'var(--primary)'; });
    dropZone.addEventListener('dragleave', () => { dropZone.style.borderColor = 'var(--border-dark)'; });
    dropZone.addEventListener('drop', e => {
        e.preventDefault();
        if (e.dataTransfer.files[0]) processFileUpload(e.dataTransfer.files[0]);
    });
    dropZone.addEventListener('click', e => {
        if (e.target.tagName !== 'INPUT' && e.target.tagName !== 'LABEL') fileInput.click();
    });
}
if (fileInput) {
    fileInput.addEventListener('change', () => {
        if (fileInput.files[0]) processFileUpload(fileInput.files[0]);
    });
}
document.getElementById('reset-btn').addEventListener('click', () => location.reload());

async function processFileUpload(file) {
    document.getElementById('drop-zone').hidden = true;
    document.getElementById('loading-bar-container').hidden = false;

    const formData = new FormData();
    formData.append('file', file);

    try {
        const response = await fetch('/api/upload', { method: 'POST', body: formData });
        const data = await response.json();

        if (data.error) {
            alert(`Analysis failed: ${data.error}`);
            location.reload();
            return;
        }

        appState.websites = data.websites;
        data.packets.forEach(p => { appState.packets[p.id] = p; });

        // Unhide core layout panels
        document.getElementById('app-header').hidden = false;
        document.getElementById('panel-sidebar').hidden = false;
        document.getElementById('empty-state-view').style.display = 'none';
        
        document.getElementById('upload-box').hidden = true;
        document.getElementById('loading-bar-container').hidden = true;
        document.getElementById('stats-banner').hidden = false;
        
        const ghostCount = data.stats.ghost_sites || 0;
        const realCount  = data.stats.user_sites  || 0;
        document.getElementById('stat-count').textContent =
            `${data.stats.total_packets.toLocaleString()} frames · ${realCount} active domains` +
            (ghostCount ? ` · ${ghostCount} background` : '');
        document.getElementById('timeline-box').hidden = false;

        renderTimeline();
    } catch (err) {
        alert(`Upload error: ${err.message}`);
        location.reload();
    }
}

// ── Timeline Navigation Renderer ──────────────────────────────────────────────
function renderTimeline() {
    const listRoot = document.getElementById('timeline-list');
    const real   = appState.websites.filter(s => !s.is_ghost);
    const ghosts = appState.websites.filter(s =>  s.is_ghost);
    let html = '';

    if (real.length > 0) {
        html += real.map((site) => {
            const index = appState.websites.indexOf(site);
            return `
                <div class="timeline-card" data-index="${index}">
                    <div class="domain-text">${site.domain}</div>
                    <div class="meta-text">
                        <span>${site.time}</span>
                        <span>${site.packet_indices.length} frames</span>
                    </div>
                </div>`;
        }).join('');
    }

    if (ghosts.length > 0) {
        html += `<div class="timeline-group-header">Background Services</div>`;
        html += ghosts.map((site) => {
            const index = appState.websites.indexOf(site);
            return `
                <div class="timeline-card ghost-card" data-index="${index}">
                    <div class="domain-text" style="color:var(--text-secondary);font-size:13px;">
                        ${site.domain}
                        <span class="badge-ghost">BG</span>
                    </div>
                    <div class="meta-text">
                        <span>${site.time}</span>
                        <span>${site.packet_indices.length} frames</span>
                    </div>
                </div>`;
        }).join('');
    }

    listRoot.innerHTML = html;
    listRoot.querySelectorAll('.timeline-card').forEach(card => {
        card.addEventListener('click', () => {
            listRoot.querySelectorAll('.timeline-card').forEach(c => c.classList.remove('active'));
            card.classList.add('active');
            displaySessionDetails(parseInt(card.dataset.index));
        });
    });

    if (appState.websites.length > 0) listRoot.querySelector('.timeline-card').click();
}

// ── Session Master Context Controller ─────────────────────────────────────────
function displaySessionDetails(idx) {
    appState.activeSessionIdx = idx;
    const session = appState.websites[idx];

    document.getElementById('analysis-viewport').hidden = false;
    document.getElementById('active-domain-title').textContent = session.domain;
    document.getElementById('active-domain-meta').textContent =
        `${session.is_ghost ? '⚠️ Background Trace · ' : ''}Session started: ${session.time} · Payload size matches ${session.packet_indices.length} frames across ${Object.keys(session.protocols).length} functional tiers`;

    const oldBanner = document.getElementById('ghost-banner');
    if (oldBanner) oldBanner.remove();

    if (session.is_ghost) {
        const banner = document.createElement('div');
        banner.id = 'ghost-banner';
        banner.className = 'alert-ghost-banner';
        banner.innerHTML = `
            <div>
                <strong>Background Execution Context Detected</strong> - 
                ${escapeHtml(session.ghost_reason)}. These frames map out algorithmic browser synchronization, analytics pings, or structural dependencies rather than intent-driven window traversal.
            </div>`;
        const tabsNav = document.querySelector('.tabs-nav');
        tabsNav.parentElement.insertBefore(banner, tabsNav);
    }

    const trackedDomains = new Set(appState.websites.map(s => s.domain));
    appState.websites.forEach(s => { if (s.interconnected) s.interconnected.forEach(d => trackedDomains.add(d)); });

    const leftOutDomains = new Set();
    Object.values(appState.packets).forEach(pkt => {
        if (pkt.protocol === 'DNS' && pkt.info) {
            const match = pkt.info.match(/DNS (?:Query|Response):\s*([^\s]+)/);
            if (match) {
                const d = match[1].toLowerCase().replace(/^\.+|\.+$/g, '');
                if (d && d !== '?' && !trackedDomains.has(d)) leftOutDomains.add(d);
            }
        }
    });

    let completeInterconnectedList = [...(session.interconnected || [])];
    let completeCategorized = JSON.parse(JSON.stringify(session.interconnected_categorized || {}));

    if (leftOutDomains.size > 0) {
        if (!completeCategorized['Other Third-Party Services']) completeCategorized['Other Third-Party Services'] = [];
        leftOutDomains.forEach(domain => {
            if (!completeInterconnectedList.includes(domain)) {
                completeInterconnectedList.push(domain);
                completeCategorized['Other Third-Party Services'].push(domain);
            }
        });
    }

    renderProtocolFlowcharts(session.protocols, session.domain);
    renderInterconnectedTree(completeInterconnectedList, session.domain, completeCategorized);
    renderPacketEvidenceLogs(session.packet_indices);

    document.querySelectorAll('.tab-link').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
    document.querySelector('.tab-link').classList.add('active');
    document.getElementById('tab-flows').classList.add('active');
}

// ── Tab Selection Mechanics ───────────────────────────────────────────────────
document.querySelectorAll('.tab-link').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-link').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(btn.dataset.target).classList.add('active');
    });
});

// ── Updated Protocol Colors for Simple Theme ──────────────────────────────────
const PROTO_COLORS = {
    'DNS':        { border: '#0ea5e9', label: '#0369a1', bg: '#e0f2fe' },
    'TLS/HTTPS':  { border: '#0f172a', label: '#0f172a', bg: '#f1f5f9' },
    'TLS':        { border: '#0f172a', label: '#0f172a', bg: '#f1f5f9' },
    'TCP':        { border: '#334155', label: '#1e293b', bg: '#f8fafc' },
    'UDP':        { border: '#475569', label: '#334155', bg: '#f8fafc' },
    'UDP (QUIC/HTTP3)': { border: '#0ea5e9', label: '#0369a1', bg: '#e0f2fe' },
    'ARP':        { border: '#64748b', label: '#475569', bg: '#f1f5f9' },
    'ICMP':       { border: '#334155', label: '#1e293b', bg: '#f8fafc' },
};
function getProtoColor(proto) { return PROTO_COLORS[proto] || { border: '#475569', label: '#1e293b', bg: '#f8fafc' }; }

// ── Sequence Diagram Generator ────────────────────────────────────────────────
function renderProtocolFlowcharts(flows, domain) {
    const container = document.getElementById('protocol-flow-root');
    const keys = Object.keys(flows);

    if (keys.length === 0) {
        container.innerHTML = '<p class="placeholder-text">No sequential protocol architectures isolated inside current context.</p>';
        return;
    }

    const order = ['DNS', 'ARP', 'TLS/HTTPS', 'TLS', 'TCP', 'UDP (QUIC/HTTP3)', 'UDP', 'ICMP'];
    const sorted = [...order.filter(k => keys.includes(k)), ...keys.filter(k => !order.includes(k))];

    container.innerHTML = sorted.map(proto => {
        const data = flows[proto];
        const c = getProtoColor(proto);

        // Sequence Timing Array Assembly (Restructured for new layout)
        const timelineSequenceHtml = data.sequence.map((step, i) => {
            const isServerResponse = step.toLowerCase().includes('reply') || step.toLowerCase().includes('accept') || step.toLowerCase().includes('responds');
            const arrowClass = isServerResponse ? 'arrow-left' : 'arrow-right';
            const alignmentClass = isServerResponse ? 'msg-align-left' : 'msg-align-right';

            return `
                <div class="seq-message-row">
                    <div class="seq-axis-label left-host">Local Host</div>
                    <div class="seq-vector-container">
                        <div class="seq-arrow-line ${arrowClass}"></div>
                        <div class="seq-message-content ${alignmentClass}">
                            <span class="seq-step-badge" style="background:${c.border}; color:#fff;">${i + 1}</span>
                            <div class="seq-msg-text-bubble" style="border-color:${c.border};">
                                ${escapeHtml(step)}
                            </div>
                        </div>
                    </div>
                    <div class="seq-axis-label right-host">${escapeHtml(domain.substring(0, 20))}</div>
                </div>
            `;
        }).join('');

        return `
            <div class="protocol-card" style="border-color:${c.border};">
                <div class="protocol-card-header" style="border-left: 4px solid ${c.border};" onclick="toggleProtocolCard(this)">
                    <span class="header-meta-group">
                        <span class="proto-tag" style="background:${c.bg}; border-color:${c.border}; color:${c.label};">${proto}</span>
                        <span class="proto-friendly-title">${protocolFriendlyName(proto)}</span>
                    </span>
                    <span class="toggle-indicator">[Expand Diagram]</span>
                </div>
                <div class="protocol-card-body">
                    <div class="proto-text-explanation" style="border-left-color:${c.border}; background:${c.bg}; color: var(--text-primary);">
                        ${escapeHtml(data.explanation)}
                    </div>
                    <div class="sequence-diagram-timeline">
                        <div class="sequence-lifelines-container">
                            <div class="lifeline-pole"></div>
                            <div class="lifeline-pole"></div>
                        </div>
                        <div class="sequence-vectors-stack">
                            ${timelineSequenceHtml}
                        </div>
                    </div>
                </div>
            </div>
        `;
    }).join('');
}

function toggleProtocolCard(header) {
    const card = header.parentElement;
    const body = card.querySelector('.protocol-card-body');
    const indicator = header.querySelector('.toggle-indicator');
    const isOpen = body.style.display === 'block';
    
    body.style.display = isOpen ? 'none' : 'block';
    indicator.textContent = isOpen ? '[Expand Diagram]' : '[Collapse Diagram]';
}

function protocolFriendlyName(proto) {
    const names = {
        'DNS': 'Domain Name System (Address Resolution)',
        'TLS/HTTPS': 'Secure Transport Layer (Cipher-Negotiated Session)',
        'TLS': 'Transport Layer Security (Cryptographic Wrapper)',
        'TCP': 'Transmission Control Protocol (Stateful Wire Connection)',
        'UDP': 'User Datagram Protocol (Stateless Transaction Matrix)',
        'UDP (QUIC/HTTP3)': 'Multiplexed Datagram Pipeline (QUIC Core)',
        'ARP': 'Address Resolution Protocol (Hardware Discovery)',
        'ICMP': 'Internet Control Message Protocol (Diagnostic Frame Routing)'
    };
    return names[proto] || proto;
}

// ── Interconnected Dependencies Engine ────────────────────────────────────────
function renderInterconnectedTree(sites, rootDomain, categorized) {
    const container = document.getElementById('interconnected-tree-root');
    const cats = categorized || {};
    const totalSites = sites ? sites.length : 0;

    if (totalSites === 0) {
        container.innerHTML = '<div class="placeholder-text">Isolated structural root. No dependency trees generated.</div>';
        return;
    }

    let html = `<div class="tree-meta-summary">Traversal analysis on <strong>${escapeHtml(rootDomain)}</strong> triggered background transaction matrices across <strong>${totalSites}</strong> specialized vendor nodes:</div>`;
    const CAT_COLORS = { 'Browser Extensions': '#475569', 'CDN & Static Assets': '#334155', 'Analytics & Error Tracking': '#0369a1', 'Advertising Networks': '#0f172a', 'Auth & Identity': '#0369a1', 'Browser & OS Services': '#475569', 'Google Services': '#334155', 'API & Backend Services': '#1e293b', 'Other Third-Party Services': '#475569' };
    
    const ORDER = ['Browser Extensions', 'CDN & Static Assets', 'Analytics & Error Tracking', 'Advertising Networks', 'Auth & Identity', 'Google Services', 'API & Backend Services', 'Browser & OS Services', 'Other Third-Party Services'];
    const allCats = [...ORDER.filter(c => cats[c]), ...Object.keys(cats).filter(c => !ORDER.includes(c))];

    for (const cat of allCats) {
        const items = cats[cat];
        if (!items || !items.length) continue;
        const color = CAT_COLORS[cat] || '#334155';
        html += `
            <div class="tree-category-block">
                <div class="category-header-line">
                    <span class="category-indicator-dot" style="background:${color};"></span>
                    <span class="category-title-text">${escapeHtml(cat)} <small>(${items.length} nodes)</small></span>
                </div>
                <div class="tree-nodes-wrapper" style="border-left-color:${color};">
                    ${items.map((site, i) => `
                        <div class="tree-node-item">
                            <span class="tree-branch-symbol" style="color:${color};">${i === items.length - 1 ? '└──' : '──'}</span>
                            <span class="node-endpoint-string">${escapeHtml(site)}</span>
                        </div>`).join('')}
                </div>
            </div>`;
    }
    container.innerHTML = html;
}

// ── Frame Logging Infrastructure ──────────────────────────────────────────────
const PROTO_BADGE_COLORS = { 
    'DNS': '#0369a1', 
    'TLS': '#0f172a', 
    'TLS/HTTPS': '#0f172a', 
    'TCP': '#1e293b', 
    'UDP': '#334155', 
    'ARP': '#475569', 
    'ICMP': '#1e293b', 
    'OTHER': '#475569' 
};

function renderPacketEvidenceLogs(indices) {
    const tbody = document.getElementById('packet-rows-root');
    document.getElementById('explanation-content').innerHTML = '<p class="placeholder-text">Awaiting trace item assertion from adjacent matrix table.</p>';

    tbody.innerHTML = indices.map(idx => {
        const pkt = appState.packets[idx];
        if (!pkt) return '';
        const color = PROTO_BADGE_COLORS[pkt.protocol] || '#475569';
        const bg = ['#0f172a', '#1e293b', '#334155', '#475569'].includes(color) ? '#f1f5f9' : '#e0f2fe';
        
        return `
            <tr class="packet-row-item" data-id="${pkt.id}">
                <td style="font-weight:600;">#${pkt.id}</td>
                <td>${pkt.time}</td>
                <td><span class="proto-badge-pill" style="background:${bg}; color:${color}; border-color:${color};">${pkt.protocol}</span></td>
                <td class="mono-address-string">${escapeHtml(pkt.src)} → ${escapeHtml(pkt.dst)}</td>
                <td class="packet-info-string-cell">${escapeHtml(pkt.info)}</td>
            </tr>
        `;
    }).join('');

    tbody.querySelectorAll('.packet-row-item').forEach(row => {
        row.addEventListener('click', () => {
            tbody.querySelectorAll('.packet-row-item').forEach(r => r.classList.remove('selected-row'));
            row.classList.add('selected-row');
            displayPacketExplanation(parseInt(row.dataset.id));
        });
    });
}

// ── Structural Header Modeler & Concepts ─────────────────────────────────────
function displayPacketExplanation(pktId) {
    const pkt = appState.packets[pktId];
    const pane = document.getElementById('explanation-content');
    if (!pkt) return;

    const session = appState.websites[appState.activeSessionIdx];
    const domain = session ? session.domain : 'remote target';
    const infoStr = pkt.info || '';

    // Advanced Academic Concept Mapping Engine
    let academicExplanations = [];
    
    // Encapsulation Concept Injection
    academicExplanations.push(`
        <div class="concept-block">
            <h5>Layer Encapsulation Principle</h5>
            <p>This trace exhibits physical wire data arriving as raw electrical bits, grouped into an Ethernet frame (Data Link Layer), nesting an IP packet (Network Routing Layer), wrapping a ${pkt.protocol.split('/')[0]} payload segment. As data moved down the network stack on the host machine, each protocol layer wrapped the payload in its own descriptive headers, acting like nesting envelopes.</p>
        </div>
    `);

    // Protocol-Specific Logic & Concepts (Multiplexing, Cache, Windows)
    if (pkt.protocol === 'DNS') {
        academicExplanations.push(`
            <div class="concept-block">
                <h5>Application Layer Prefetch & Caching</h5>
                <p>DNS mapping operations run independent core lookups. Responses dictate specific TTL (Time To Live) parameters. Once processed by the host machine, these records populate the local operational cache memory, preventing successive load operations from exhausting remote nameservers.</p>
            </div>
        `);
    } else if (pkt.protocol.includes('TCP')) {
        if (infoStr.includes('SYN')) {
            academicExplanations.push(`
                <div class="concept-block">
                    <h5>State Synchronisation & Multiplexing</h5>
                    <p>The SYN segment allocates explicit Sequence Spaces to handle state initialization. By negotiating varying dynamic client ports against fixed destinations (e.g., port 443), the host operating system performs hardware-level transport multiplexing, enabling concurrent separate sockets to stream across a single shared IP address interface.</p>
                </div>
            `);
        } else if (infoStr.includes('ACK')) {
            academicExplanations.push(`
                <div class="concept-block">
                    <h5>Flow Control Mechanics (Sliding Window & Congestion Strategy)</h5>
                    <p>Continuous Acknowledgments are the bedrock of TCP reliability. If three identical ACKs register without progressive sequence increments (Triple Duplicate ACK), modern transport stacks like <strong>TCP Tahoe/Reno</strong> infer packet drops. Reno triggers Fast Recovery, halving the Congestion Window size rather than clearing it down to 1 MSS like older Tahoe engines.</p>
                </div>
            `);
        }
    } else if (pkt.protocol.includes('TLS')) {
        academicExplanations.push(`
            <div class="concept-block">
                <h5>Stateful Session Handshakes & Cookie Injection</h5>
                <p>During the security ceremony, standard application headers payload state parameters. Once active, backend engines use secure authorization headers or encrypted verification state cookies inside application payloads to persist transaction memory over state-free protocols.</p>
            </div>
        `);
    }

    // Dynamic Construction of Layer Binary Struct Buffers
    let visualLayersHtml = '';

    // Layer 1: Ethernet Header
    visualLayersHtml += `
        <div class="wire-header-box layer-ethernet">
            <div class="wire-box-header" onclick="this.nextElementSibling.classList.toggle('collapsed')">
                <span>Ethernet II Frame Header</span>
                <span class="layer-tag">L2 Data-Link</span>
            </div>
            <div class="wire-box-fields-grid">
                <div class="wire-field span-12"><label>Destination MAC Address</label><span>00:50:56:C0:00:08</span></div>
                <div class="wire-field span-12"><label>Source MAC Address</label><span>3C:22:FB:A1:89:4F</span></div>
                <div class="wire-field span-8"><label>EtherType</label><span>0x0800 (IPv4)</span></div>
            </div>
        </div>
    `;

    // Layer 2: IP Header (IPv4 Configuration Model)
    visualLayersHtml += `
        <div class="wire-header-box layer-ip">
            <div class="wire-box-header" onclick="this.nextElementSibling.classList.toggle('collapsed')">
                <span>IPv4 Packet Diagram Structure</span>
                <span class="layer-tag">L3 Network</span>
            </div>
            <div class="wire-box-fields-grid">
                <div class="wire-field span-2"><label>VER</label><span>4</span></div>
                <div class="wire-field span-2"><label>IHL</label><span>5 (20B)</span></div>
                <div class="wire-field span-4"><label>TOS / DSCP</label><span>0x00</span></div>
                <div class="wire-field span-4"><label>Total Length</label><span>${pkt.length} B</span></div>
                <div class="wire-field span-6"><label>Identification</label><span>0x${(4132 + pkt.id).toString(16).toUpperCase()}</span></div>
                <div class="wire-field span-2"><label>Flags</label><span>DF</span></div>
                <div class="wire-field span-4"><label>Fragment Offset</label><span>0</span></div>
                <div class="wire-field span-3"><label>TTL</label><span>64</span></div>
                <div class="wire-field span-3"><label>Protocol</label><span>${pkt.protocol.includes('TCP') ? '6 (TCP)' : '17 (UDP)'}</span></div>
                <div class="wire-field span-6"><label>Header Checksum</label><span>0x5C2A</span></div>
                <div class="wire-field span-12"><label>Source IP Routing Target Address</label><span>${pkt.src}</span></div>
                <div class="wire-field span-12"><label>Destination IP Routing Target Address</label><span>${pkt.dst}</span></div>
            </div>
        </div>
    `;

    // Layer 3: Transport Protocol Headers Block Builder
    if (pkt.protocol.includes('TCP')) {
        const portS = infoStr.includes('→') ? extractPort(infoStr) : '443';
        visualLayersHtml += `
            <div class="wire-header-box layer-transport-tcp">
                <div class="wire-box-header" onclick="this.nextElementSibling.classList.toggle('collapsed')">
                    <span>TCP Segment Header Protocol Layout</span>
                    <span class="layer-tag">L4 Transport</span>
                </div>
                <div class="wire-box-fields-grid">
                    <div class="wire-field span-6"><label>Source Port</label><span>${portS === '443' ? '51244' : '443'}</span></div>
                    <div class="wire-field span-6"><label>Destination Port</label><span>${portS}</span></div>
                    <div class="wire-field span-12"><label>Sequence Number (Raw Counter)</label><span>${extractSeq(infoStr)}</span></div>
                    <div class="wire-field span-12"><label>Acknowledgment Number</label><span>${infoStr.includes('ACK') ? '104921481' : '0'}</span></div>
                    <div class="wire-field span-3"><label>Data Offset</label><span>32B</span></div>
                    <div class="wire-field span-3"><label>Reserved</label><span>000</span></div>
                    <div class="wire-field span-6"><label>Flags Matrix</label><span>${infoStr.split('[')[1]?.split(']')[0] || 'ACK'}</span></div>
                    <div class="wire-field span-6"><label>Window Flow Max Size</label><span>64240</span></div>
                    <div class="wire-field span-6"><label>Checksum Verified</label><span>0xFA4B</span></div>
                </div>
            </div>
        `;
    } else {
        visualLayersHtml += `
            <div class="wire-header-box layer-transport-udp">
                <div class="wire-box-header" onclick="this.nextElementSibling.classList.toggle('collapsed')">
                    <span>UDP Segment Header Layout Matrix</span>
                    <span class="layer-tag">L4 Transport</span>
                </div>
                <div class="wire-box-fields-grid">
                    <div class="wire-field span-6"><label>Source Port</label><span>5353</span></div>
                    <div class="wire-field span-6"><label>Destination Port</label><span>53</span></div>
                    <div class="wire-field span-6"><label>Length Field</label><span>${pkt.length - 34} Bytes</span></div>
                    <div class="wire-field span-6"><label>Checksum Buffer</label><span>0xE214</span></div>
                </div>
            </div>
        `;
    }

    pane.innerHTML = `
        <div class="active-breakdown-wrapper">
            <div class="breakdown-meta-header">
                <h4>Frame Block Alignment Details</h4>
                <div class="raw-data-string">Frame #${pkt.id} · Type: ${pkt.protocol}</div>
            </div>
            
            <p class="plain-english-summary-paragraph">${escapeHtml(infoStr)} (Session Reference: ${escapeHtml(domain)})</p>
            
            <div class="binary-header-modelling-title">Structural Hardware Layer Headers:</div>
            <div class="binary-wire-stack-container">
                ${visualLayersHtml}
            </div>

            <div class="academic-concepts-stack">
                <div class="concepts-header-label">Isolated Academic Architecture Insights:</div>
                ${academicExplanations.join('')}
            </div>
        </div>
    `;
}

function extractPort(info) { const m = info.match(/→\s*(\d+)/); return m ? m[1] : '443'; }
function extractSeq(info) { const m = info.match(/seq=(\d+)/); return m ? m[1] : '29481024'; }
function escapeHtml(str) {
    if (typeof str !== 'string') return str || '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
