const BASE_URL = "http://localhost:3005";
let userProfile = null;
let activeChatPhone = null;
let localFriendsList = [];
let localGroupsList = [];
let serverAccountsCache = [];
let blockedNumbers = [];
let deletedNumbers = [];
let tempGroupBase64 = null;
let tempAvatarBase64 = null;
let activeTheme = 'dark';

let selectedMemberPhoneContext = null;
let selectedGroupContextId = null;

window.onload = function() {
    const savedSession = localStorage.getItem('orion_user');
    const savedBlocks = localStorage.getItem('orion_blocks');
    const savedDeletes = localStorage.getItem('orion_deletes');
    activeTheme = localStorage.getItem('orion_theme') || 'dark';

    if(savedBlocks) blockedNumbers = JSON.parse(savedBlocks);
    if(savedDeletes) deletedNumbers = JSON.parse(savedDeletes);

    applyThemeSystem(activeTheme);

    document.addEventListener('click', function(e) {
        const pop = document.getElementById('memberContextPopup');
        if(pop && !pop.contains(e.target)) pop.style.display = 'none';
    });

    if (savedSession) {
        userProfile = JSON.parse(savedSession);
        loadProfileAndSync();
    } else {
        openModal('modalAuthGateway');
    }
};

function applyThemeSystem(theme) {
    if(theme === 'light') {
        document.body.classList.add('light-theme');
    } else {
        document.body.classList.remove('light-theme');
    }
}

function toggleTheme() {
    activeTheme = (activeTheme === 'dark') ? 'light' : 'dark';
    localStorage.setItem('orion_theme', activeTheme);
    applyThemeSystem(activeTheme);
}

function openModal(id) {
    const modal = document.getElementById(id);
    if(modal) modal.style.display = 'flex';
}

function closeModal(id) {
    const modal = document.getElementById(id);
    if(modal) modal.style.display = 'none';
}

// MANAGEMENT AUTENTIFICARE
async function handleSignIn() {
    const phone = document.getElementById('siPhone').value.trim();
    const pass = document.getElementById('siPassword').value.trim();
    if(!phone || !pass) return alert("Fill in phone and password.");

    try {
        const res = await fetch(`${BASE_URL}/api/accounts/login`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ phone, password: pass })
        });
        const data = await res.json();
        if(data.success) {
            userProfile = data.user;
            localStorage.setItem('orion_user', JSON.stringify(userProfile));
            closeModal('modalAuthGateway');
            loadProfileAndSync();
        } else {
            alert(data.message || "Invalid credentials.");
        }
    } catch(e) { alert("Server connectivity failure."); }
}

async function handleSignUp() {
    const name = document.getElementById('suName').value.trim();
    const phone = document.getElementById('suPhone').value.trim();
    const pass = document.getElementById('suPassword').value.trim();
    if(!name || !phone || !pass) return alert("Complete all registration items.");

    try {
        const res = await fetch(`${BASE_URL}/api/accounts/register`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ name, phone, password: pass, avatar: '', bio: 'Active Matrix Operator' })
        });
        const data = await res.json();
        if(data.success) {
            userProfile = data.user;
            localStorage.setItem('orion_user', JSON.stringify(userProfile));
            closeModal('modalAuthGateway');
            loadProfileAndSync();
        } else {
            alert(data.message || "Registration failed.");
        }
    } catch(e) { alert("Server registration exception."); }
}

function handleSignOut() {
    localStorage.removeItem('orion_user');
    location.reload();
}

function loadProfileAndSync() {
    if(!userProfile) return;
    document.getElementById('myGlobalName').innerText = userProfile.name;
    document.getElementById('myGlobalPhone').innerText = `@${userProfile.phone}`;
    
    const avatarEl = document.getElementById('myGlobalAvatar');
    if(avatarEl) {
        avatarEl.style.backgroundImage = userProfile.avatar ? `url(${userProfile.avatar})` : 'none';
    }

    // Inițiem ciclurile de sincronizare periodică
    setInterval(syncEngineCycle, 2000);
    syncEngineCycle();
}

// CORE CHAT RENDERING SINK
async function syncEngineCycle() {
    if(!userProfile) return;
    try {
        // 1. Luăm toți utilizatorii și grupurile de pe server
        let res = await fetch(`${BASE_URL}/api/accounts/list`);
        serverAccountsCache = await res.json();

        res = await fetch(`${BASE_URL}/api/groups/list`);
        const groups = await res.json();

        localFriendsList = serverAccountsCache.filter(u => u.phone !== userProfile.phone);
        localGroupsList = groups.filter(g => g.members && g.members.includes(userProfile.phone));

        renderSidebarChannels();

        // 2. Dacă avem un chat deschis, încărcăm mesajele lui
        if(activeChatPhone) {
            const isGroup = activeChatPhone.startsWith('group_');
            const endpoint = isGroup 
                ? `${BASE_URL}/api/messages/group/${activeChatPhone}`
                : `${BASE_URL}/api/messages/direct/${userProfile.phone}/${activeChatPhone}`;

            const mRes = await fetch(endpoint);
            const messages = await mRes.json();
            renderMessages(messages);
        }
    } catch(e) { console.error("Sync transmission fault:", e); }
}

function renderSidebarChannels() {
    const listContainer = document.getElementById('peerListItems');
    if(!listContainer) return;
    
    let html = '';

    // Adăugăm canalul cu Inteligența Artificială OrionAI
    const aiActive = (activeChatPhone === 'orion') ? 'active' : '';
    html += `
        <div class="peer-item ${aiActive}" onclick="selectActiveChannel('orion', 'OrionAI Platform')">
            <div class="peer-avatar-placeholder" style="background-color: var(--border-neon); display:flex; align-items:center; justify-content:center; color:#fff; font-weight:bold;">AI</div>
            <div class="peer-meta">
                <div class="peer-name">🤖 OrionAI Assistant</div>
                <div class="peer-status-text">Automated Network Core Oracle</div>
            </div>
        </div>
    `;

    // Proprietățile mele / Notițe proprii
    const notesActive = (activeChatPhone === userProfile.phone) ? 'active' : '';
    html += `
        <div class="peer-item ${notesActive}" onclick="selectActiveChannel('${userProfile.phone}', 'Secure Personal Terminal (Notes)')">
            <div class="peer-avatar-placeholder" style="background-color: #2ecc71; display:flex; align-items:center; justify-content:center; color:#fff; font-weight:bold;">🔒</div>
            <div class="peer-meta">
                <div class="peer-name">My Secured Vault</div>
                <div class="peer-status-text">Encrypted self data transmission</div>
            </div>
        </div>
    `;

    // Randăm grupurile din care fac parte
    localGroupsList.forEach(g => {
        const act = (activeChatPhone === g.id) ? 'active' : '';
        const bg = g.avatar ? `background-image: url(${g.avatar})` : 'background-color: #e67e22';
        html += `
            <div class="peer-item ${act}" onclick="selectActiveChannel('${g.id}', '${g.name}')" oncontextmenu="handleGroupRightClick(event, '${g.id}')">
                <div class="peer-avatar-placeholder" style="${bg}"></div>
                <div class="peer-meta">
                    <div class="peer-name">👥 ${g.name}</div>
                    <div class="peer-status-text">${g.directive || 'No directive issued'}</div>
                </div>
            </div>
        `;
    });

    // Randăm utilizatorii directi (Peers)
    localFriendsList.forEach(u => {
        if(blockedNumbers.includes(u.phone)) return;
        const act = (activeChatPhone === u.phone) ? 'active' : '';
        const bg = u.avatar ? `background-image: url(${u.avatar})` : 'background-color: #7f8c8d';
        html += `
            <div class="peer-item ${act}" onclick="selectActiveChannel('${u.phone}', '${u.name}')" oncontextmenu="handleUserRightClick(event, '${u.phone}')">
                <div class="peer-avatar-placeholder" style="${bg}"></div>
                <div class="peer-meta">
                    <div class="peer-name">${u.name}</div>
                    <div class="peer-status-text">${u.bio || 'Offline matrix link'}</div>
                </div>
            </div>
        `;
    });

    listContainer.innerHTML = html;
}

function selectActiveChannel(phone, name) {
    activeChatPhone = phone;
    document.getElementById('activeChannelTitleName').innerText = name;
    document.getElementById('activeChannelStatusMeta').innerText = `Direct Node link active: @${phone}`;
    
    // Verificăm ce ID are containerul tău (chatMessages sau messagesContainer)
    const container = document.getElementById('chatMessages') || document.getElementById('messagesContainer');
    if(container) container.innerHTML = '';
    
    syncEngineCycle();
}

// FUNCȚIA REPARATĂ: Folosește structura ta nativă de HTML/CSS
function renderMessages(messages) {
    // Încearcă ambele ID-uri pentru a fi sigur că nimerește structura ta
    const container = document.getElementById('chatMessages') || document.getElementById('messagesContainer');
    if (!container) return;
    
    container.innerHTML = '';

    if (!activeChatPhone) {
        container.innerHTML = '<div style="text-align:center; padding:40px; color:var(--text-muted); font-size: 0.8rem;">Selectează un contact pentru a începe.</div>';
        return;
    }

    if (!messages || messages.length === 0) {
        container.innerHTML = '<div style="text-align:center; padding:20px; color:var(--text-muted); font-size: 0.8rem;">Nu există mesaje în acest canal.</div>';
        return;
    }

    messages.forEach(msg => {
        if (deletedNumbers && deletedNumbers.includes(msg.id)) return;

        const isMe = (msg.sender === userProfile.phone);

        // Folosim direct clasa msg-wrapper și sent/received pentru a lăsa CSS-ul tău să lucreze
        const wrapper = document.createElement('div');
        wrapper.className = `msg-wrapper ${isMe ? 'sent' : 'received'}`;

        // Căutăm avatarul expeditorului (dacă nu suntem noi)
        let avatarUrl = '';
        if (!isMe) {
            const match = serverAccountsCache.find(a => a.phone === msg.sender);
            if (match && match.avatar) avatarUrl = match.avatar;
        }

        const avatarHTML = !isMe ? `<div class="avatar-img" style="background-image: url('${avatarUrl}');"></div>` : '';
        const senderTitleHTML = (!isMe && activeChatPhone.startsWith('group_')) 
            ? `<div class="msg-sender-title">${msg.senderName || msg.sender}</div>` 
            : '';

        const bubbleContent = document.createElement('div');
        bubbleContent.className = 'msg-bubble-content';
        bubbleContent.innerHTML = `
            ${senderTitleHTML}
            <div class="msg-bubble">${msg.text}</div>
            <div class="msg-timestamp">${msg.timestampText || ''}</div>
        `;

        if (!isMe) {
            wrapper.innerHTML = avatarHTML; 
        }
        
        wrapper.appendChild(bubbleContent);

        // Ștergere locală
        wrapper.oncontextmenu = function(e) {
            e.preventDefault();
            if(confirm("Ștergi acest mesaj local?")) {
                if(!deletedNumbers) deletedNumbers = [];
                deletedNumbers.push(msg.id);
                localStorage.setItem('orion_deletes', JSON.stringify(deletedNumbers));
                renderMessages(messages);
            }
        };

        container.appendChild(wrapper);
    });

    container.scrollTop = container.scrollHeight;
}

// ENHANCED MESSAGE DISPATCHER
async function handleSendMessage() {
    const input = document.getElementById('chatInputFieldMessage');
    if(!input) return;
    const text = input.value.trim();
    if(!text || !activeChatPhone) return;

    input.value = '';

    try {
        if(activeChatPhone === userProfile.phone) {
            await fetch(`${BASE_URL}/api/messages/send`, {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ sender: userProfile.phone, receiver: userProfile.phone, text: text, senderName: `${userProfile.name} (Notes)` })
            });
            syncEngineCycle();
            return;
        }

        if(activeChatPhone === 'orion') {
            await fetch(`${BASE_URL}/api/messages/send`, {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ sender: userProfile.phone, receiver: 'orion', text: text, senderName: userProfile.name })
            });
            syncEngineCycle();

            const res = await fetch(`${BASE_URL}/api/orionai-chat`, {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ mesaj: text })
            });
            const aiData = await res.json();
            const aiResponse = aiData.raspuns || "Error connecting to OrionAI interface.";

            await fetch(`${BASE_URL}/api/messages/send`, {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ sender: 'orion', receiver: userProfile.phone, text: aiResponse, senderName: 'OrionAI' })
            });
            syncEngineCycle();
            return;
        }

        await fetch(`${BASE_URL}/api/messages/send`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ sender: userProfile.phone, receiver: activeChatPhone, text: text, senderName: userProfile.name })
        });
        syncEngineCycle();

    } catch(e) { console.error("Message dispatch failure:", e); }
}

// MANAGEMENT CONTEXT-MENU (CLICK DREPT)
function handleUserRightClick(e, phone) {
    e.preventDefault();
    selectedMemberPhoneContext = phone;
    selectedGroupContextId = null;

    const pop = document.getElementById('memberContextPopup');
    if(pop) {
        pop.style.display = 'block';
        pop.style.left = `${e.pageX}px`;
        pop.style.top = `${e.pageY}px`;
    }
}

function handleGroupRightClick(e, groupId) {
    e.preventDefault();
    selectedGroupContextId = groupId;
    selectedMemberPhoneContext = null;

    const pop = document.getElementById('memberContextPopup');
    if(pop) {
        pop.style.display = 'block';
        pop.style.left = `${e.pageX}px`;
        pop.style.top = `${e.pageY}px`;
    }
}

function triggerBlockSelectedContextPeer() {
    if(!selectedMemberPhoneContext) return alert("Select an operator node first.");
    if(confirm(`Block link with node @${selectedMemberPhoneContext}?`)) {
        blockedNumbers.push(selectedMemberPhoneContext);
        localStorage.setItem('orion_blocks', JSON.stringify(blockedNumbers));
        activeChatPhone = null;
        syncEngineCycle();
    }
}

async function triggerAddMemberToSelectedContextGroup() {
    if(!selectedMemberPhoneContext) return alert("Right click a user to bind them.");
    const gName = prompt("Enter exact Group ID to bind this user to:");
    if(!gName) return;

    try {
        const res = await fetch(`${BASE_URL}/api/groups/add-member`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ groupId: gName, phone: selectedMemberPhoneContext })
        });
        const data = await res.json();
        alert(data.success ? "Node successfully bound to Matrix Group!" : "Binding failed.");
    } catch(e) { alert("Group binding interface exception."); }
}

// COMPONENTA SETTINGS & GRUPURI (FILE UPLOADS)
function openSettingsControlPanel() {
    if(!userProfile) return;
    document.getElementById('settingsProfileNameField').value = userProfile.name || '';
    document.getElementById('settingsProfileBioField').value = userProfile.bio || '';
    const preview = document.getElementById('settingsAvatarPreviewNode');
    if(preview) preview.style.backgroundImage = userProfile.avatar ? `url(${userProfile.avatar})` : 'none';
    openModal('modalSettingsPanel');
}

function processAvatarUploadChange(input) {
    const file = input.files[0];
    if(!file) return;
    const reader = new FileReader();
    reader.onload = function(e) {
        tempAvatarBase64 = e.target.result;
        document.getElementById('settingsAvatarPreviewNode').style.backgroundImage = `url(${tempAvatarBase64})`;
    };
    reader.readAsDataURL(file);
}

async function saveProfileModificationsSettings() {
    const name = document.getElementById('settingsProfileNameField').value.trim();
    const bio = document.getElementById('settingsProfileBioField').value.trim();

    try {
        const res = await fetch(`${BASE_URL}/api/accounts/update`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                phone: userProfile.phone,
                name: name,
                bio: bio,
                avatar: tempAvatarBase64 || userProfile.avatar || ''
            })
        });
        const data = await res.json();
        if(data.success) {
            userProfile = data.user;
            localStorage.setItem('orion_user', JSON.stringify(userProfile));
            closeModal('modalSettingsPanel');
            loadProfileAndSync();
        }
    } catch(e) { alert("Error updating profile."); }
}

function processGroupAvatarUploadChange(input) {
    const file = input.files[0];
    if(!file) return;
    const reader = new FileReader();
    reader.onload = function(e) {
        tempGroupBase64 = e.target.result;
        document.getElementById('groupAvatarPreviewDisplay').style.backgroundImage = `url(${tempGroupBase64})`;
    };
    reader.readAsDataURL(file);
}

async function handleCreateGroupMatrix() {
    const name = document.getElementById('newGroupNameField').value.trim();
    const directive = document.getElementById('newGroupDescField').value.trim();
    if(!name) return alert("Group name is mandatory.");

    try {
        const res = await fetch(`${BASE_URL}/api/groups/create`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                name: name,
                directive: directive,
                creator: userProfile.phone,
                avatar: tempGroupBase64 || ''
            })
        });
        const data = await res.json();
        if(data.success) {
            closeModal('modalCreateGroupPanel');
            tempGroupBase64 = null;
            document.getElementById('groupAvatarPreviewDisplay').style.backgroundImage = 'none';
            document.getElementById('newGroupNameField').value = '';
            document.getElementById('newGroupDescField').value = '';
            syncEngineCycle();
        }
    } catch(e) { alert("Error generating group blueprint."); }
}

function notifyServerTypingState() {
    // Opțional: funcționalitate pentru starea 'typing...'
}