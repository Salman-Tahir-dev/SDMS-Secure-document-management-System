// DMS High-Contrast Editorial Frontend Controller
let currentUser = null;
let authMode = "login";
let activeSharingDocId = null;

const authModal = document.getElementById("authModal");
const shareModal = document.getElementById("shareModal");
const toast = document.getElementById("toast");

function showToast(message, isError = false) {
  toast.innerText = message;
  toast.style.borderColor = isError ? "var(--color-danger)" : "var(--color-lime-border)";
  toast.style.borderLeftColor = isError ? "var(--color-danger)" : "var(--color-lime)";
  toast.style.display = "block";
  setTimeout(() => {
    toast.style.display = "none";
  }, 4000);
}

// ==========================================
// Section 5: Architecture Visualization Controller
// ==========================================
const stageDetails = [
  {
    step: 1,
    title: "Document Ingestion",
    tech: "IN-MEMORY RAM BUFFER",
    text: "Raw plaintext payload ingested in RAM. Cryptographic SHA-512 digest baseline is calculated before hitting storage."
  },
  {
    step: 2,
    title: "AES-256-GCM Envelope Encryption",
    tech: "AEAD 256-BIT SYMMETRIC CIPHER",
    text: "Dedicated 256-bit DEK generated via CSPRNG. File encrypted with 96-bit random IV; 128-bit authentication tag produced."
  },
  {
    step: 3,
    title: "UUID Storage Isolation",
    tech: "OPAQUE DISK PERSISTENCE",
    text: "Ciphertext persisted to /storage/docs/<uuid>.enc. Metadata stored separately in SQL. Disk theft yields 0 plaintext."
  },
  {
    step: 4,
    title: "Access Governance (DAC & Anti-IDOR)",
    tech: "SERVER-SIDE ACL INTERCEPTOR",
    text: "Every download strictly verifies DocumentAccess (Owner/Editor/Viewer). Instant revocation (revoked=True) takes effect in 0ms."
  },
  {
    step: 5,
    title: "Integrity Verification & Tamper Audit",
    tech: "SHA-512 IMMUTABLE HASH-CHAIN",
    text: "Decryption checks GCM tag and matches SHA-512 digest. Event is linked into immutable SHA-512 hash chain."
  }
];

function highlightStage(stageNum) {
  for (let i = 1; i <= 5; i++) {
    const el = document.getElementById(`stage${i}`);
    if (el) {
      if (i === stageNum) {
        el.classList.add("active-stage");
      } else {
        el.classList.remove("active-stage");
      }
    }
  }

  const stage = stageDetails[stageNum - 1];
  const terminalText = document.getElementById("terminalText");
  if (terminalText) {
    terminalText.innerHTML = `<span class="highlight">[STAGE ${stage.step}: ${stage.title}]</span> ${stage.text}`;
  }
}

let isSimulating = false;
async function runPipelineSimulation() {
  if (isSimulating) return;
  isSimulating = true;

  for (let i = 1; i <= 5; i++) {
    highlightStage(i);
    await new Promise((r) => setTimeout(r, 1400));
  }

  const terminalText = document.getElementById("terminalText");
  if (terminalText) {
    terminalText.innerHTML = `<span class="highlight">[TRACE COMPLETE]</span> Cryptographic pipeline verified. AES-256-GCM AEAD, SHA-512 baselines, and hash-chain audit active.`;
  }
  isSimulating = false;
}

// Navigation Tabs
document.querySelectorAll(".nav-segment-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-segment-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");

    const targetTabId = btn.getAttribute("data-tab");
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.style.display = pane.id === targetTabId ? "block" : "none";
    });

    if (targetTabId === "tabDocuments") loadMyDocuments();
    if (targetTabId === "tabShared") loadSharedDocuments();
    if (targetTabId === "tabAudit") loadAuditLogs();
  });
});

// Auth Modal
function openAuthModal(mode = "login") {
  authMode = mode;
  authModal.classList.add("active");
  const isReg = mode === "register";

  document.getElementById("authModalTitle").innerText = isReg ? "Create Account" : "Sign In";
  document.getElementById("regEmailGroup").style.display = isReg ? "block" : "none";
  document.getElementById("regRoleGroup").style.display = isReg ? "block" : "none";
  document.getElementById("authUsernameLabel").innerText = isReg ? "Choose Username" : "Username or Email";

  const prompt = document.getElementById("authSwitchPrompt");
  if (isReg) {
    prompt.innerHTML = `Already registered? <a href="#" id="authSwitchLink" style="color: var(--color-lime); text-decoration: none;">Sign In</a>`;
  } else {
    prompt.innerHTML = `Don't have an account? <a href="#" id="authSwitchLink" style="color: var(--color-lime); text-decoration: none;">Register</a>`;
  }

  document.getElementById("authSwitchLink").onclick = (e) => {
    e.preventDefault();
    openAuthModal(isReg ? "login" : "register");
  };
}

function closeAuthModal() {
  authModal.classList.remove("active");
}

// Auth Submit
document.getElementById("btnSubmitAuth").onclick = async () => {
  const username = document.getElementById("authUsername").value.trim();
  const password = document.getElementById("authPassword").value;
  const email = document.getElementById("authEmail").value.trim();
  const role = document.getElementById("authRole").value;

  if (authMode === "register") {
    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, email, password, role }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Registration failed");

      showToast("Registered successfully. Signing in...");
      await loginUser(username, password);
    } catch (err) {
      showToast(err.message, true);
    }
  } else {
    await loginUser(username, password);
  }
};

async function loginUser(usernameOrEmail, password) {
  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username_or_email: usernameOrEmail, password }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Login failed");

    closeAuthModal();
    showToast(`Authenticated as ${data.user.username}`);
    await checkSession();
  } catch (err) {
    showToast(err.message, true);
  }
}

// Session Check
async function checkSession() {
  try {
    const res = await fetch("/api/auth/me");
    if (res.ok) {
      const data = await res.json();
      currentUser = data.user;
      renderLoggedInUI();
    } else {
      currentUser = null;
      renderLoggedOutUI();
    }
  } catch (e) {
    currentUser = null;
    renderLoggedOutUI();
  }
}

function renderLoggedInUI() {
  document.getElementById("heroSection").style.display = "none";
  document.getElementById("workspaceSection").style.display = "block";
  document.getElementById("navSegment").style.display = "flex";
  document.getElementById("userProfile").style.display = "flex";
  document.getElementById("guestControls").style.display = "none";

  document.getElementById("displayUsername").innerText = currentUser.username;
  const roleTag = document.getElementById("displayRole");
  roleTag.innerText = currentUser.role;
  if (currentUser.role === "admin") {
    roleTag.classList.add("admin");
  } else {
    roleTag.classList.remove("admin");
  }

  // Audit Tab restricted to Admin (Least Privilege)
  document.getElementById("auditNavBtn").style.display = currentUser.role === "admin" ? "block" : "none";

  loadMyDocuments();
}

function renderLoggedOutUI() {
  document.getElementById("heroSection").style.display = "flex";
  document.getElementById("workspaceSection").style.display = "none";
  document.getElementById("navSegment").style.display = "none";
  document.getElementById("userProfile").style.display = "none";
  document.getElementById("guestControls").style.display = "block";
}

// Logout
document.getElementById("btnLogoutBtn").onclick = async () => {
  await fetch("/api/auth/logout", { method: "POST" });
  showToast("Logged out.");
  checkSession();
};

// ==========================================
// File Upload & Drag-and-Drop
// ==========================================
const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");

dropzone.onclick = () => fileInput.click();

dropzone.ondragover = (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
};

dropzone.ondragleave = () => dropzone.classList.remove("dragover");

dropzone.ondrop = (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files.length > 0) {
    uploadFile(e.dataTransfer.files[0]);
  }
};

fileInput.onchange = () => {
  if (fileInput.files.length > 0) {
    uploadFile(fileInput.files[0]);
  }
};

async function uploadFile(file) {
  const formData = new FormData();
  formData.append("file", file);

  showToast(`Encrypting and depositing ${file.name}...`);

  try {
    const res = await fetch("/api/documents/upload", {
      method: "POST",
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Upload failed");

    showToast("Document encrypted at rest with AES-256-GCM.");
    fileInput.value = "";
    loadMyDocuments();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ==========================================
// Document Vault Rendering
// ==========================================
async function loadMyDocuments() {
  try {
    const docRes = await fetch("/api/documents/my-vault");
    let docs = [];
    if (docRes.ok) {
      const data = await docRes.json();
      docs = data.documents;
    }

    const tbody = document.getElementById("myDocsTableBody");
    tbody.innerHTML = "";

    if (!docs || docs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--color-subtle); padding: 36px;">Your vault is empty. Deposit a file above.</td></tr>`;
      document.getElementById("vaultCount").innerText = "0 documents in custody";
      return;
    }

    document.getElementById("vaultCount").innerText = `${docs.length} encrypted document(s) in custody`;

    docs.forEach((doc) => {
      const tr = document.createElement("tr");
      const shortHash = doc.plaintext_sha512.substring(0, 16) + "...";
      const sizeKB = (doc.file_size_bytes / 1024).toFixed(1) + " KB";
      const dateStr = new Date(doc.created_at).toLocaleDateString();

      tr.innerHTML = `
        <td>
          <div class="doc-primary-cell">
            <div class="doc-glyph"><i class="fa-solid fa-lock"></i></div>
            <div>
              <div style="font-weight: 500; color: var(--color-white);">${escapeHtml(doc.original_filename)}</div>
              <div style="font-size: 0.72rem; color: var(--color-subtle);">${doc.id}</div>
            </div>
          </div>
        </td>
        <td><code class="hash-token" title="${doc.plaintext_sha512}">${shortHash}</code></td>
        <td>${sizeKB}</td>
        <td><span class="status-pill owner">OWNER</span></td>
        <td style="color: var(--color-muted); font-size: 0.82rem;">${dateStr}</td>
        <td style="text-align: right;">
          <div style="display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap;">
            <button class="btn btn-secondary btn-sm" onclick="viewDoc('${doc.id}', '${escapeHtml(doc.original_filename)}')">
              <i class="fa-solid fa-eye"></i> View
            </button>
            <button class="btn btn-secondary btn-sm" onclick="downloadDoc('${doc.id}', '${escapeHtml(doc.original_filename)}')">
              <i class="fa-solid fa-download"></i> Download
            </button>
            <button class="btn btn-secondary btn-sm" onclick="triggerReplaceDoc('${doc.id}', '${escapeHtml(doc.original_filename)}')">
              <i class="fa-solid fa-pen-to-square"></i> Replace
            </button>
            <button class="btn btn-secondary btn-sm" onclick="openShareModal('${doc.id}', '${escapeHtml(doc.original_filename)}')">
              <i class="fa-solid fa-share-nodes"></i> Share
            </button>
            <button class="btn btn-danger-outline btn-sm" onclick="deleteDoc('${doc.id}')">
              <i class="fa-solid fa-trash"></i>
            </button>
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error(err);
  }
}

async function loadSharedDocuments() {
  try {
    const res = await fetch("/api/documents/shared-with-me");
    const data = await res.json();
    const tbody = document.getElementById("sharedDocsTableBody");
    tbody.innerHTML = "";

    const docs = data.shared_documents || [];
    if (docs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--color-subtle); padding: 36px;">No documents shared with you.</td></tr>`;
      return;
    }

    docs.forEach((doc) => {
      const tr = document.createElement("tr");
      const sizeKB = (doc.file_size_bytes / 1024).toFixed(1) + " KB";
      const perms = doc.permissions || [doc.my_permission || "VIEW"];
      const permBadges = perms.map((p) => {
        const cls = p === "EDITOR" ? "editor" : "viewer";
        return `<span class="status-pill ${cls}" style="margin-right: 4px;">${p}</span>`;
      }).join("");

      const expiryNote = doc.is_expired
        ? `<div style="font-size: 0.72rem; color: var(--color-danger); margin-top: 4px;">EXPIRED</div>`
        : (doc.expires_at ? `<div style="font-size: 0.72rem; color: var(--color-muted); margin-top: 4px;">Expires: ${new Date(doc.expires_at).toLocaleString()}</div>` : "");

      let actionsHtml = "";
      if (doc.can_view) {
        actionsHtml += `<button class="btn btn-secondary btn-sm" onclick="viewDoc('${doc.id}', '${escapeHtml(doc.original_filename)}')"><i class="fa-solid fa-eye"></i> View</button>`;
      }
      if (doc.can_download) {
        actionsHtml += `<button class="btn btn-secondary btn-sm" onclick="downloadDoc('${doc.id}', '${escapeHtml(doc.original_filename)}')"><i class="fa-solid fa-download"></i> Download</button>`;
      }
      if (doc.can_edit) {
        actionsHtml += `<button class="btn btn-secondary btn-sm" onclick="triggerReplaceDoc('${doc.id}', '${escapeHtml(doc.original_filename)}')"><i class="fa-solid fa-pen-to-square"></i> Replace</button>`;
      }

      tr.innerHTML = `
        <td>
          <div class="doc-primary-cell">
            <div class="doc-glyph"><i class="fa-solid fa-file-shield"></i></div>
            <div style="font-weight: 500;">${escapeHtml(doc.original_filename)}</div>
          </div>
        </td>
        <td>${escapeHtml(doc.shared_by)}</td>
        <td>
          <div>${permBadges}</div>
          ${expiryNote}
        </td>
        <td>${sizeKB}</td>
        <td style="color: var(--color-muted); font-size: 0.82rem;">${new Date(doc.updated_at).toLocaleDateString()}</td>
        <td style="text-align: right;">
          <div style="display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap;">
            ${actionsHtml || `<span style="color: var(--color-subtle); font-size: 0.78rem;">No actions</span>`}
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error(err);
  }
}

// In-App Document Viewer (no download)
let activeViewObjectUrl = null;

async function viewDoc(docId, filename) {
  const modal = document.getElementById("viewDocModal");
  const titleEl = document.getElementById("viewDocTitle");
  const bodyEl = document.getElementById("viewDocBody");

  titleEl.innerText = filename;
  bodyEl.innerHTML = `<div style="color: var(--color-muted);">Decrypting in memory & verifying SHA-512 integrity...</div>`;
  modal.classList.add("active");

  if (activeViewObjectUrl) {
    window.URL.revokeObjectURL(activeViewObjectUrl);
    activeViewObjectUrl = null;
  }

  try {
    const res = await fetch(`/api/documents/${docId}/view?format=preview`, {
      headers: { "Accept": "application/json" }
    });
    if (res.status === 422) {
      const errData = await res.json();
      closeViewModal();
      showToast(`TAMPER DETECTED! ${errData.details}`, true);
      return;
    }
    if (!res.ok) {
      const errData = await res.json();
      closeViewModal();
      showToast(errData.error || "Unable to open document", true);
      return;
    }

    const preview = await res.json();
    if (preview.kind === "html") {
      bodyEl.innerHTML = preview.html;
    } else if (preview.kind === "text") {
      const pre = document.createElement("pre");
      pre.style.margin = "0";
      pre.style.whiteSpace = "pre-wrap";
      pre.style.wordBreak = "break-word";
      pre.style.fontFamily = "monospace";
      pre.style.fontSize = "0.86rem";
      pre.style.lineHeight = "1.55";
      pre.textContent = preview.text;
      bodyEl.innerHTML = "";
      bodyEl.appendChild(pre);
    } else if (preview.kind === "image") {
      bodyEl.innerHTML = `<div style="text-align:center;"><img src="${preview.data_url}" alt="${escapeHtml(filename)}" style="max-width:100%; max-height:55vh; border-radius:4px;"></div>`;
    } else if (preview.kind === "pdf") {
      bodyEl.innerHTML = `<iframe src="${preview.data_url}#toolbar=0" style="width:100%; height:55vh; border:none; border-radius:4px; background:#fff;"></iframe>`;
    } else {
      bodyEl.innerHTML = `<div style="padding: 24px; text-align: center; color: var(--color-muted);">
        <i class="fa-solid fa-file-lock" style="font-size: 2rem; color: var(--color-lime); margin-bottom: 12px; display: block;"></i>
        ${escapeHtml(preview.message || "Preview not available for this binary format.")}
      </div>`;
    }
  } catch (err) {
    closeViewModal();
    showToast(err.message, true);
  }
}

function closeViewModal() {
  document.getElementById("viewDocModal").classList.remove("active");
  if (activeViewObjectUrl) {
    window.URL.revokeObjectURL(activeViewObjectUrl);
    activeViewObjectUrl = null;
  }
}

// Replace File (EDITOR / OWNER)
let activeReplaceDocId = null;
const replaceFileInput = document.getElementById("replaceFileInput");

function triggerReplaceDoc(docId, filename) {
  activeReplaceDocId = docId;
  replaceFileInput.value = "";
  replaceFileInput.click();
}

replaceFileInput.addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file || !activeReplaceDocId) return;

  const formData = new FormData();
  formData.append("file", file);

  try {
    showToast(`Re-encrypting and replacing document with ${file.name}...`);
    const res = await fetch(`/api/documents/${activeReplaceDocId}/replace`, {
      method: "POST",
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Replace failed");

    showToast(`Document replaced and re-encrypted as ${data.document.original_filename}`);
    loadMyDocuments();
    loadSharedDocuments();
  } catch (err) {
    showToast(err.message, true);
  } finally {
    activeReplaceDocId = null;
  }
});

// Download & Decrypt on the fly
async function downloadDoc(docId, filename) {
  showToast(`Verifying GCM tag and SHA-512 integrity for ${filename}...`);
  try {
    const res = await fetch(`/api/documents/${docId}/download`);
    if (res.status === 422) {
      const errData = await res.json();
      showToast(`TAMPER DETECTED! ${errData.details}`, true);
      return;
    }
    if (!res.ok) {
      const errData = await res.json();
      showToast(errData.error || "Download failed", true);
      return;
    }

    const blob = await res.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    a.remove();
    showToast(`Successfully decrypted and downloaded ${filename}`);
  } catch (err) {
    showToast(err.message, true);
  }
}

// Delete
async function deleteDoc(docId) {
  if (!confirm("Are you sure you want to securely delete this encrypted file?")) return;
  try {
    const res = await fetch(`/api/documents/${docId}`, { method: "DELETE" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    showToast("Document purged from encrypted storage.");
    loadMyDocuments();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ==========================================
// Sharing & DAC Revocation
// ==========================================
async function openShareModal(docId, filename) {
  activeSharingDocId = docId;
  document.getElementById("shareDocName").innerText = `Target: ${filename}`;
  shareModal.classList.add("active");
  loadAclList(docId);
}

function closeShareModal() {
  shareModal.classList.remove("active");
}

async function loadAclList(docId) {
  const tbody = document.getElementById("aclTableBody");
  tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--color-subtle);">Loading permissions...</td></tr>`;

  try {
    const res = await fetch(`/api/documents/${docId}/permissions`);
    const data = await res.json();
    const permissions = data.permissions || [];

    tbody.innerHTML = "";
    const externalGrants = permissions.filter((p) => p.permission_level !== "OWNER");
    if (externalGrants.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--color-subtle); padding: 18px;">No external access granted.</td></tr>`;
      return;
    }

    externalGrants.forEach((p) => {
      const tr = document.createElement("tr");
      let statusBadge = `<span style="color: var(--color-lime); font-size: 0.75rem; font-weight: 600;">ACTIVE</span>`;
      if (p.revoked) {
        statusBadge = `<span style="color: var(--color-danger); font-size: 0.75rem; font-weight: 600;">REVOKED</span>`;
      } else if (p.is_expired) {
        statusBadge = `<span style="color: var(--color-danger); font-size: 0.75rem; font-weight: 600;">EXPIRED</span>`;
      }

      const permList = p.permissions || [p.permission_level];
      const permHtml = permList.map((perm) => {
        const cls = perm === "EDITOR" ? "editor" : "viewer";
        return `<span class="status-pill ${cls}" style="margin-right: 4px;">${perm}</span>`;
      }).join("");

      const expiresHtml = p.expires_at
        ? `<span style="font-size: 0.75rem; color: var(--color-muted);">${new Date(p.expires_at).toLocaleString()}</span>`
        : `<span style="font-size: 0.75rem; color: var(--color-subtle);">Never</span>`;

      tr.innerHTML = `
        <td style="color: var(--color-white); font-weight: 500;">${escapeHtml(p.username)}</td>
        <td>${permHtml}</td>
        <td>${expiresHtml}</td>
        <td>${statusBadge}</td>
        <td style="text-align: right;">
          ${!p.revoked ? `
            <button class="btn btn-danger-outline btn-sm" onclick="revokeUserAccess('${docId}', '${escapeHtml(p.username)}')">
              Revoke
            </button>
          ` : `<span style="color: var(--color-subtle); font-size: 0.75rem;">No Access</span>`}
        </td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error(err);
  }
}

document.getElementById("btnGrantAccess").onclick = async () => {
  const targetUser = document.getElementById("shareTargetUser").value.trim();
  const permissions = [];
  if (document.getElementById("permView").checked) permissions.push("VIEW");
  if (document.getElementById("permDownload").checked) permissions.push("DOWNLOAD");
  if (document.getElementById("permEditor").checked) permissions.push("EDITOR");

  const rawExpiry = document.getElementById("shareExpiryDate").value;
  const expiresAt = rawExpiry ? new Date(rawExpiry).toISOString() : null;

  if (!targetUser) {
    showToast("Please enter a username or email.", true);
    return;
  }
  if (permissions.length === 0) {
    showToast("Select at least one permission (View, Download, or Editor).", true);
    return;
  }

  try {
    const res = await fetch(`/api/documents/${activeSharingDocId}/share`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username_or_email: targetUser,
        permissions,
        expires_at: expiresAt,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    showToast(`Access granted to ${data.shared_with}: ${data.permissions.join(", ")}`);
    document.getElementById("shareTargetUser").value = "";
    document.getElementById("shareExpiryDate").value = "";
    loadAclList(activeSharingDocId);
  } catch (err) {
    showToast(err.message, true);
  }
};

async function revokeUserAccess(docId, username) {
  try {
    const res = await fetch(`/api/documents/${docId}/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    showToast(`Access for ${username} revoked immediately.`);
    loadAclList(docId);
  } catch (err) {
    showToast(err.message, true);
  }
}

// ==========================================
// Audit Ledger Controller (Admin Only)
// ==========================================
async function loadAuditLogs() {
  const tbody = document.getElementById("auditTableBody");
  tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--color-subtle);">Querying SHA-512 chain...</td></tr>`;

  try {
    const res = await fetch("/api/audit/logs");
    const data = await res.json();

    if (!res.ok) throw new Error(data.error || "Failed to load audit logs");

    tbody.innerHTML = "";
    const logs = data.logs || [];

    if (logs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--color-subtle); padding: 36px;">No audit records.</td></tr>`;
      return;
    }

    logs.forEach((log) => {
      const tr = document.createElement("tr");
      const shortPrev = log.prev_hash.substring(0, 10) + "...";
      const shortCurr = log.record_hash.substring(0, 10) + "...";

      tr.innerHTML = `
        <td><strong style="color: var(--color-lime);">#${log.id}</strong></td>
        <td style="font-size: 0.8rem; color: var(--color-muted);">${log.timestamp}</td>
        <td><span style="font-weight: 600; font-size: 0.8rem; color: var(--color-white);">${log.action}</span></td>
        <td>${log.user_id ? "User " + log.user_id : '<span style="color:var(--color-subtle)">SYSTEM</span>'}</td>
        <td><code>${log.ip_address}</code></td>
        <td><code title="${log.prev_hash}" class="hash-token">${shortPrev}</code></td>
        <td><code title="${log.record_hash}" class="hash-token" style="color: var(--color-lime); border-color: var(--color-lime-border);">${shortCurr}</code></td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--color-danger);">${err.message}</td></tr>`;
  }
}

document.getElementById("btnVerifyChain").onclick = async () => {
  const banner = document.getElementById("integrityBanner");
  banner.style.display = "block";
  banner.innerText = "Recalculating SHA-512 hash chain across all blocks...";
  banner.style.background = "var(--bg-surface-elevated)";
  banner.style.border = "1px solid var(--border-medium)";
  banner.style.color = "var(--color-white)";

  try {
    const res = await fetch("/api/audit/verify-integrity");
    const data = await res.json();

    if (data.integrity_verified) {
      banner.style.background = "var(--color-lime-subtle)";
      banner.style.border = "1px solid var(--color-lime-border)";
      banner.style.color = "var(--color-lime)";
      banner.innerHTML = `<i class="fa-solid fa-check"></i> <strong>CHAIN INTEGRITY VERIFIED:</strong> ${data.message}`;
    } else {
      banner.style.background = "var(--color-danger-subtle)";
      banner.style.border = "1px solid var(--color-danger)";
      banner.style.color = "var(--color-danger)";
      banner.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> <strong>TAMPER DETECTED:</strong> ${data.message}`;
    }
  } catch (err) {
    banner.style.background = "var(--color-danger-subtle)";
    banner.style.border = "1px solid var(--color-danger)";
    banner.style.color = "var(--color-danger)";
    banner.innerText = err.message;
  }
};

document.getElementById("btnRefreshDocs").onclick = loadMyDocuments;
document.getElementById("btnRefreshShared").onclick = loadSharedDocuments;
document.getElementById("btnRefreshAudit").onclick = loadAuditLogs;

function escapeHtml(str) {
  if (!str) return "";
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// Initial Boot
checkSession();

// ==========================================
// Cinematic Particle Atmosphere Engine (HTML5 Canvas)
// Floating specks, lime glitter, neutral-white dust, shimmer & optical depth
// ==========================================
(function initParticleAtmosphere() {
  const canvas = document.getElementById("particleCanvas");
  if (!canvas) return;

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const isReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  let width = 0;
  let height = 0;
  let particles = [];
  let mouseOffset = { x: 0, y: 0, targetX: 0, targetY: 0 };
  let animationFrameId = null;

  // Particle configuration: 85-110 scattered specks for optimal elegance without overcrowding
  const PARTICLE_COUNT = 95;

  function resize() {
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = width * window.devicePixelRatio || width;
    canvas.height = height * window.devicePixelRatio || height;
    ctx.scale(window.devicePixelRatio || 1, window.devicePixelRatio || 1);
  }

  window.addEventListener("resize", () => {
    resize();
    initParticles();
  });

  // Particle Factory
  class Particle {
    constructor() {
      this.reset(true);
    }

    reset(initial = false) {
      // Natural horizontal spread across viewport
      this.x = Math.random() * width;
      // Vertically, distribute naturally with slightly higher density around lower hero & security pipeline
      this.y = initial 
        ? Math.random() * height 
        : (Math.random() < 0.2 ? -10 : height + 10);

      // Sizing: Mostly microscopic (0.8px - 1.8px), rare focal specks (up to 2.4px)
      const sizeSeed = Math.random();
      if (sizeSeed > 0.88) {
        this.size = 1.8 + Math.random() * 0.7; // Rare slightly larger speck
        this.hasGlow = true;
      } else if (sizeSeed > 0.45) {
        this.size = 1.1 + Math.random() * 0.5; // Medium particle
        this.hasGlow = false;
      } else {
        this.size = 0.7 + Math.random() * 0.4; // Fine dust speck
        this.hasGlow = false;
      }

      // Color Palette: 60% Lime Green (#C6F432), 40% Neutral Dim White (#FFFFFF)
      this.isLime = Math.random() < 0.62;
      this.baseR = this.isLime ? 198 : 255;
      this.baseG = this.isLime ? 244 : 255;
      this.baseB = this.isLime ? 50 : 255;

      // Base Opacity (dim, subtle, never harsh)
      this.baseAlpha = this.isLime 
        ? (0.15 + Math.random() * 0.45) 
        : (0.10 + Math.random() * 0.30);
      this.currentAlpha = this.baseAlpha;

      // Organic Drifting Speeds (Very slow, multi-directional)
      // Depth layering: smaller particles drift slower
      const depthFactor = this.size / 2.2;
      this.vx = (Math.random() - 0.5) * 0.22 * depthFactor;
      this.vy = -(0.08 + Math.random() * 0.20) * depthFactor; // Gentle upward/ambient float

      // Shimmer properties (individual independent pulse frequency)
      this.shimmerSpeed = 0.015 + Math.random() * 0.035;
      this.shimmerPhase = Math.random() * Math.PI * 2;
    }

    update() {
      if (!isReducedMotion) {
        // Multi-directional organic drift
        this.x += this.vx + mouseOffset.x * 0.003 * (this.size / 2.0);
        this.y += this.vy + mouseOffset.y * 0.003 * (this.size / 2.0);

        // Independent subtle shimmer (brightness modulation)
        this.shimmerPhase += this.shimmerSpeed;
        const shimmerMod = Math.sin(this.shimmerPhase) * 0.35;
        this.currentAlpha = Math.max(0.04, Math.min(0.85, this.baseAlpha + shimmerMod));

        // Wrap around viewport boundaries naturally
        if (this.y < -20) this.y = height + 10;
        if (this.y > height + 20) this.y = -10;
        if (this.x < -20) this.x = width + 10;
        if (this.x > width + 20) this.x = -10;
      }
    }

    draw() {
      ctx.save();
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.size, 0, Math.PI * 2);

      // Subtle atmospheric glow on select particles
      if (this.hasGlow && this.isLime) {
        ctx.shadowBlur = 8;
        ctx.shadowColor = "rgba(198, 244, 50, 0.45)";
      }

      ctx.fillStyle = `rgba(${this.baseR}, ${this.baseG}, ${this.baseB}, ${this.currentAlpha})`;
      ctx.fill();
      ctx.restore();
    }
  }

  function initParticles() {
    particles = [];
    for (let i = 0; i < PARTICLE_COUNT; i++) {
      particles.push(new Particle());
    }
  }

  // Mouse Parallax Interaction (Barely noticeable depth shift, smooth LERP)
  window.addEventListener("mousemove", (e) => {
    if (isReducedMotion) return;
    const normX = (e.clientX / width - 0.5) * 2;
    const normY = (e.clientY / height - 0.5) * 2;
    mouseOffset.targetX = normX * 18;
    mouseOffset.targetY = normY * 14;
  }, { passive: true });

  // Main Render Loop
  let lastTime = 0;
  function render(time) {
    // Throttle / smooth motion
    ctx.clearRect(0, 0, width, height);

    // LERP mouse offset for organic fluid movement
    mouseOffset.x += (mouseOffset.targetX - mouseOffset.x) * 0.04;
    mouseOffset.y += (mouseOffset.targetY - mouseOffset.y) * 0.04;

    for (let i = 0; i < particles.length; i++) {
      particles[i].update();
      particles[i].draw();
    }

    animationFrameId = requestAnimationFrame(render);
  }

  // Page Visibility Optimization: Pause loop when user switches tabs
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      if (animationFrameId) cancelAnimationFrame(animationFrameId);
    } else {
      animationFrameId = requestAnimationFrame(render);
    }
  });

  // Boot Canvas
  resize();
  initParticles();
  animationFrameId = requestAnimationFrame(render);
})();

// ==========================================
// Subtle Restrained Mouse Interaction for Ambient Illumination
// ==========================================
(function initAmbientLightInteraction() {
  const orbPrimary = document.getElementById("ambientOrbPrimary");
  const orbSecondary = document.getElementById("ambientOrbSecondary");
  if (!orbPrimary || !orbSecondary) return;

  // Check if reduced motion is requested
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

  let mouseX = 0;
  let mouseY = 0;
  let currentX = 0;
  let currentY = 0;
  let ticking = false;

  window.addEventListener("mousemove", (e) => {
    // Calculate normalized offset from screen center (-1 to 1)
    const normX = (e.clientX / window.innerWidth - 0.5) * 2;
    const normY = (e.clientY / window.innerHeight - 0.5) * 2;

    // Restrain maximum shift to 35px so it feels like natural optical depth
    mouseX = normX * 35;
    mouseY = normY * 25;

    if (!ticking) {
      window.requestAnimationFrame(updateLightPosition);
      ticking = true;
    }
  }, { passive: true });

  function updateLightPosition() {
    // Smooth lerp (linear interpolation)
    currentX += (mouseX - currentX) * 0.05;
    currentY += (mouseY - currentY) * 0.05;

    // Apply gentle sub-pixel translation to the glowing orbs without overriding CSS keyframes
    orbPrimary.style.margin = `${currentY}px 0 0 ${currentX}px`;
    orbSecondary.style.margin = `${-currentY * 0.6}px 0 0 ${-currentX * 0.7}px`;

    if (Math.abs(mouseX - currentX) > 0.1 || Math.abs(mouseY - currentY) > 0.1) {
      window.requestAnimationFrame(updateLightPosition);
    } else {
      ticking = false;
    }
  }
})();
