package com.nullkey.vault.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Label
import androidx.compose.material.icons.rounded.RestoreFromTrash
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarBorder
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.PasswordGeneratorSheet
import com.nullkey.vault.ui.components.SecretRevealRow
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.SecurePasswordField
import com.nullkey.vault.ui.components.bringIntoViewOnFocus
import com.nullkey.vault.ui.components.cleanUserMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.apm_mobile_ffi.BackupCodeBytes
import uniffi.apm_mobile_ffi.CardDetailBytes
import uniffi.apm_mobile_ffi.CardInputBytes
import uniffi.apm_mobile_ffi.CustomFieldView
import uniffi.apm_mobile_ffi.IdentityDetailBytes
import uniffi.apm_mobile_ffi.NoteDetailBytes
import uniffi.apm_mobile_ffi.PasswordDetailBytes
import uniffi.apm_mobile_ffi.PasswordHistoryMetaView
import uniffi.apm_mobile_ffi.PasswordInputBytes
import uniffi.apm_mobile_ffi.TagFolderView
import uniffi.apm_mobile_ffi.VaultItemSummaryView

/**
 * `SCR-04` Vault Home (`Tab 1`):
 * - Blind-index search pill + Sync/Offline dot + quick Trash chip.
 * - Category filter chips with live counts (`All`, `Logins`, `Cards`, `Notes`, `IDs`, `Backups`).
 * - Empty-vault quick-start checklist when 0 items.
 * - Favorites pinned first, clean rounded Pixel M3 Expressive cards showing metadata only.
 */
@Composable
fun VaultHomeScreen(
    container: AppContainer,
    epoch: ULong,
    strictOffline: Boolean,
    captureProtection: Boolean,
    listState: LazyListState = rememberLazyListState(),
    selectedCategory: String = "all",
    onSelectedCategoryChange: (String) -> Unit = {},
    query: String = "",
    onQueryChange: (String) -> Unit = {},
    onOpenDetail: (VaultItemSummaryView) -> Unit,
    onOpenCreate: (String) -> Unit,
    onOpenTrash: () -> Unit,
) {
    var allItems by remember { mutableStateOf<List<VaultItemSummaryView>>(emptyList()) }
    var tags by remember { mutableStateOf<List<TagFolderView>>(emptyList()) }
    var itemTagMap by remember { mutableStateOf<Map<String, List<String>>>(emptyMap()) }
    var selectedTagId by remember { mutableStateOf<String?>(null) }
    var showCreatePicker by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    fun reload() {
        runCatching { container.engine.listSummaries(epoch, "all", "") }
            .onSuccess { allItems = it; errorMsg = null }
            .onFailure { errorMsg = it.message }
        runCatching {
            tags = container.engine.tagsList(epoch)
            itemTagMap = container.engine.tagsAllItemsMap(epoch)
                .associate { "${it.category}:${it.rowId}" to it.tagIds }
        }
    }

    LaunchedEffect(epoch) { reload() }

    val counts = remember(allItems) {
        mapOf(
            "all" to allItems.size,
            "password" to allItems.count { it.category == "password" },
            "card" to allItems.count { it.category == "card" },
            "note" to allItems.count { it.category == "note" },
            "identity" to allItems.count { it.category == "identity" },
            "backup" to allItems.count { it.category == "backup" },
        )
    }

    val filtered = remember(allItems, selectedCategory, selectedTagId, itemTagMap, query) {
        val q = query.trim().lowercase()
        allItems.filter { item ->
            val catMatch = selectedCategory == "all" || item.category == selectedCategory
            val tagMatch = selectedTagId == null ||
                itemTagMap["${item.category}:${item.rowId}"]?.contains(selectedTagId) == true
            val qMatch = q.isEmpty() ||
                item.title.lowercase().contains(q) ||
                item.subtitle.lowercase().contains(q)
            catMatch && tagMatch && qMatch
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
            Spacer(modifier = Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "NullKey",
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                )
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = if (strictOffline) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.primaryContainer,
                    ) {
                        Text(
                            text = if (strictOffline) "Offline" else "Online OK",
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        )
                    }
                    IconButton(onClick = onOpenTrash) {
                        Icon(Icons.Rounded.RestoreFromTrash, contentDescription = "Trash & Conflicts")
                    }
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = query,
                onValueChange = onQueryChange,
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                placeholder = { Text("Search vault...") },
                singleLine = true,
                shape = RoundedCornerShape(28.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(
                    "all" to "All",
                    "password" to "Logins",
                    "card" to "Cards",
                    "note" to "Notes",
                    "identity" to "IDs / Wi-Fi",
                    "backup" to "Backup Codes",
                ).forEach { (key, label) ->
                    FilterChip(
                        selected = selectedCategory == key,
                        onClick = { onSelectedCategoryChange(key) },
                        label = { Text("$label (${counts[key] ?: 0})") },
                    )
                }
            }

            if (tags.isNotEmpty()) {
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilterChip(
                        selected = selectedTagId == null,
                        onClick = { selectedTagId = null },
                        label = { Text("All Tags") },
                    )
                    tags.forEach { t ->
                        FilterChip(
                            selected = selectedTagId == t.id,
                            onClick = { selectedTagId = if (selectedTagId == t.id) null else t.id },
                            leadingIcon = {
                                Box(
                                    modifier = Modifier
                                        .size(10.dp)
                                        .clip(CircleShape)
                                        .background(parseTagColor(t.colorHex)),
                                )
                            },
                            label = { Text(t.name) },
                        )
                    }
                }
            }

            if (errorMsg != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(errorMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(modifier = Modifier.height(10.dp))

            if (allItems.isEmpty()) {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Your vault is empty", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                        Text("1. Add your first login or scan a TOTP QR code.", style = MaterialTheme.typography.bodyMedium)
                        Text("2. Create a Shamir Recovery Kit or back up pepper.key.", style = MaterialTheme.typography.bodyMedium)
                        Text("3. Enable Chrome 135+ Autofill in Settings.", style = MaterialTheme.typography.bodyMedium)
                        Spacer(modifier = Modifier.height(4.dp))
                        Button(
                            onClick = { onOpenCreate("password") },
                            shape = RoundedCornerShape(16.dp),
                            modifier = Modifier.height(48.dp),
                        ) {
                            Text("Add First Login")
                        }
                    }
                }
            } else {
                LazyColumn(
                    state = listState,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    items(filtered, key = { "${it.category}:${it.rowId}" }) { item ->
                        Surface(
                            onClick = { onOpenDetail(item) },
                            shape = RoundedCornerShape(24.dp),
                            color = MaterialTheme.colorScheme.surfaceContainer,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.padding(16.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = item.title,
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = buildString {
                                            append(item.subtitle)
                                            if (item.hasTotp) append(" · 2FA")
                                            if (item.quarantined) append(" · Needs repair")
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = if (item.quarantined) {
                                            MaterialTheme.colorScheme.error
                                        } else {
                                            MaterialTheme.colorScheme.onSurfaceVariant
                                        },
                                    )
                                }
                                if (item.isFavorite) {
                                    Icon(
                                        Icons.Rounded.Star,
                                        contentDescription = "Favorite",
                                        tint = MaterialTheme.colorScheme.primary,
                                    )
                                }
                            }
                        }
                    }
                    item { Spacer(modifier = Modifier.height(172.dp)) }
                }
            }
        }

        // Always pinned bottom-right cleanly above the FloatingPillBottomBar (~96dp total height).
        FloatingActionButton(
            onClick = { showCreatePicker = true },
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = 108.dp),
        ) {
            Icon(Icons.Rounded.Add, contentDescription = "Add Vault Item")
        }
    }

    if (showCreatePicker) {
        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = { showCreatePicker = false },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Add to Vault", style = MaterialTheme.typography.titleLarge)
                listOf(
                    "password" to "Login / Password",
                    "card" to "Payment Card",
                    "note" to "Secure Note",
                    "backup" to "2FA Backup Codes",
                ).forEach { (cat, label) ->
                    Button(
                        onClick = {
                            showCreatePicker = false
                            onOpenCreate(cat)
                        },
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                    ) { Text(label) }
                }
                OutlinedButton(
                    onClick = { showCreatePicker = false },
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) { Text("Cancel") }
            }
        }
    }
}

/**
 * `SCR-05` Item Detail Sheet: 30s auto-re-mask secrets, Favorite toggle, Password History + Restore,
 * Custom Fields, Wi-Fi QR text, Phishing badge, Edit, and Move to Trash.
 */
@Composable
fun ItemDetailScreen(
    container: AppContainer,
    epoch: ULong,
    summary: VaultItemSummaryView,
    onCopySensitive: (String, ByteArray) -> Unit,
    onEdit: (VaultItemSummaryView) -> Unit,
    onDeleted: () -> Unit,
    onBack: () -> Unit,
) {
    var pwdDetail by remember { mutableStateOf<PasswordDetailBytes?>(null) }
    var cardDetail by remember { mutableStateOf<CardDetailBytes?>(null) }
    var noteDetail by remember { mutableStateOf<NoteDetailBytes?>(null) }
    var idDetail by remember { mutableStateOf<IdentityDetailBytes?>(null) }
    var backupCodes by remember { mutableStateOf<List<BackupCodeBytes>>(emptyList()) }
    var history by remember { mutableStateOf<List<PasswordHistoryMetaView>>(emptyList()) }
    var customFields by remember { mutableStateOf<List<CustomFieldView>>(emptyList()) }
    var allTags by remember { mutableStateOf<List<TagFolderView>>(emptyList()) }
    var assignedTagIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var isFav by remember { mutableStateOf(summary.isFavorite) }
    var statusMsg by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(epoch, summary) {
        runCatching {
            if (summary.category != "backup") {
                allTags = container.engine.tagsList(epoch)
                assignedTagIds = container.engine.tagsGetForItem(epoch, summary.category, summary.rowId).toSet()
            }
            when (summary.category) {
                "password" -> {
                    val pid = summary.rowId.toLong()
                    pwdDetail = container.engine.revealPassword(epoch, pid)
                    history = container.engine.listPasswordHistory(epoch, pid)
                    customFields = container.engine.listCustomFields(epoch, "password", summary.rowId)
                }
                "card" -> {
                    cardDetail = container.engine.revealCard(epoch, summary.rowId)
                    customFields = container.engine.listCustomFields(epoch, "card", summary.rowId)
                }
                "note" -> {
                    noteDetail = container.engine.revealNote(epoch, summary.rowId.toLong())
                    customFields = container.engine.listCustomFields(epoch, "note", summary.rowId)
                }
                "identity" -> {
                    idDetail = container.engine.revealIdentity(epoch, summary.rowId)
                    customFields = container.engine.listCustomFields(epoch, "identity", summary.rowId)
                }
                "backup" -> {
                    backupCodes = container.engine.listBackupCodes(epoch, summary.rowId)
                }
            }
        }.onFailure { statusMsg = it.message }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Text(
                text = summary.title,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f),
            )
            if (summary.category != "backup") {
                IconButton(
                    onClick = {
                        val next = !isFav
                        runCatching { container.engine.setFavorite(epoch, summary.category, summary.rowId, next) }
                            .onSuccess { isFav = next }
                    },
                ) {
                    Icon(
                        if (isFav) Icons.Rounded.Star else Icons.Rounded.StarBorder,
                        contentDescription = "Toggle Favorite",
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
                IconButton(onClick = { onEdit(summary) }) {
                    Icon(Icons.Rounded.Edit, contentDescription = "Edit")
                }
            }
            IconButton(
                onClick = {
                    runCatching {
                        if (summary.category == "backup") {
                            container.engine.deleteBackupPlatform(epoch, summary.rowId)
                        } else {
                            container.engine.deleteItem(epoch, summary.category, summary.rowId)
                        }
                    }.onSuccess { onDeleted() }
                        .onFailure { statusMsg = it.message }
                },
            ) {
                Icon(Icons.Rounded.Delete, contentDescription = "Move to Trash")
            }
        }

        if (statusMsg != null) {
            Text(statusMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }

        if (summary.category != "backup" && allTags.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Rounded.Label, contentDescription = null, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                allTags.forEach { t ->
                    val active = assignedTagIds.contains(t.id)
                    FilterChip(
                        selected = active,
                        onClick = {
                            val next = if (active) assignedTagIds - t.id else assignedTagIds + t.id
                            runCatching {
                                container.engine.tagsSetForItem(epoch, summary.category, summary.rowId, next.toList())
                            }.onSuccess { updated -> assignedTagIds = updated.toSet() }
                                .onFailure { statusMsg = it.message }
                        },
                        leadingIcon = {
                            Box(
                                modifier = Modifier
                                    .size(10.dp)
                                    .clip(CircleShape)
                                    .background(parseTagColor(t.colorHex)),
                            )
                        },
                        label = { Text(t.name) },
                    )
                }
            }
        }

        pwdDetail?.let { p ->
            if (p.username.isNotEmpty()) {
                SecretRevealRow("Username", p.username.encodeToByteArray(), onCopySensitive)
            }
            SecretRevealRow("Password", p.passwordUtf8, onCopySensitive)
            if (p.notesUtf8.isNotEmpty()) {
                SecretRevealRow("Notes", p.notesUtf8, onCopySensitive)
            }
            if (history.isNotEmpty()) {
                Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainerLow, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Password History (last 5 kept)", style = MaterialTheme.typography.titleSmall)
                        history.forEach { h ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text("v${h.seq} · ${h.replacedAt}", style = MaterialTheme.typography.bodySmall)
                                OutlinedButton(
                                    onClick = {
                                        runCatching {
                                            container.engine.restorePasswordHistory(epoch, p.id, h.id)
                                            pwdDetail = container.engine.revealPassword(epoch, p.id)
                                            history = container.engine.listPasswordHistory(epoch, p.id)
                                            statusMsg = "Restored historical password."
                                        }.onFailure { statusMsg = it.message }
                                    },
                                ) { Text("Restore") }
                            }
                        }
                    }
                }
            }
        }

        cardDetail?.let { c ->
            Text("${c.brand} · Cardholder: ${c.cardholder} · Exp ${c.expMonth}/${c.expYear}", style = MaterialTheme.typography.bodyMedium)
            SecretRevealRow("Card Number", c.numberUtf8, onCopySensitive)
            if (c.cvvUtf8.isNotEmpty()) SecretRevealRow("CVV", c.cvvUtf8, onCopySensitive)
            if (c.pinUtf8.isNotEmpty()) SecretRevealRow("PIN", c.pinUtf8, onCopySensitive)
            if (c.notesUtf8.isNotEmpty()) SecretRevealRow("Notes", c.notesUtf8, onCopySensitive)
        }

        noteDetail?.let { n ->
            SecretRevealRow("Secure Note Content", n.contentUtf8, onCopySensitive)
        }

        idDetail?.let { i ->
            Text("Type: ${i.kind}", style = MaterialTheme.typography.labelLarge)
            SecretRevealRow("Details (JSON)", i.payloadJsonUtf8, onCopySensitive)
            i.wifiQrUtf8?.let { qr ->
                SecretRevealRow("Wi-Fi Share String", qr, onCopySensitive)
            }
        }

        if (backupCodes.isNotEmpty()) {
            backupCodes.forEach { c ->
                SecretRevealRow(
                    label = if (c.isUsed) "USED Backup Code" else "Available Backup Code",
                    secretBytes = c.codeUtf8,
                    onCopy = onCopySensitive,
                )
            }
        }

        if (customFields.isNotEmpty()) {
            Text("Custom Fields", style = MaterialTheme.typography.titleMedium)
            customFields.forEach { f ->
                SecretRevealRow("${f.label} (${f.fieldType})", f.valueUtf8, onCopySensitive)
            }
        }
        Spacer(modifier = Modifier.height(120.dp))
    }
}

/**
 * `SCR-06` Create / Edit Form (`password`, `card`, `note`, `backup`).
 */
@Composable
fun CreateEditItemScreen(
    container: AppContainer,
    epoch: ULong,
    category: String,
    existing: VaultItemSummaryView?,
    onSaved: () -> Unit,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val focusManager = LocalFocusManager.current
    val settings by container.settings.collectAsState()
    var title by remember { mutableStateOf(existing?.title.orEmpty()) }
    var username by remember { mutableStateOf(existing?.subtitle.orEmpty()) }
    var secret by remember { mutableStateOf("") }
    var extra by remember { mutableStateOf("") }
    var expMonth by remember { mutableStateOf("12") }
    var expYear by remember { mutableStateOf("2029") }
    var cvv by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var loadingExisting by remember(existing?.category, existing?.rowId) {
        mutableStateOf(existing != null && category in setOf("password", "card", "note"))
    }
    var loadFailed by remember(existing?.category, existing?.rowId) { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var breachNote by remember { mutableStateOf<String?>(null) }
    var showGenerator by remember { mutableStateOf(false) }

    LaunchedEffect(epoch, existing?.category, existing?.rowId) {
        val target = existing ?: return@LaunchedEffect
        if (category !in setOf("password", "card", "note")) {
            loadingExisting = false
            return@LaunchedEffect
        }
        loadingExisting = true
        loadFailed = false
        errorMsg = null
        val res = withContext(Dispatchers.IO) {
            runCatching {
                when (category) {
                    "password" -> {
                        val rowId = target.rowId.toLongOrNull()
                            ?: error("Invalid password entry ID.")
                        container.engine.revealPassword(epoch, rowId)
                    }
                    "card" -> container.engine.revealCard(epoch, target.rowId)
                    "note" -> {
                        val rowId = target.rowId.toLongOrNull()
                            ?: error("Invalid note entry ID.")
                        container.engine.revealNote(epoch, rowId)
                    }
                    else -> null
                }
            }
        }
        res.onSuccess { detail ->
            when (detail) {
                is PasswordDetailBytes -> {
                    title = detail.website
                    username = detail.username
                    secret = detail.passwordUtf8.decodeToString()
                    extra = detail.notesUtf8.decodeToString()
                    detail.passwordUtf8.fill(0)
                    detail.notesUtf8.fill(0)
                    detail.totpConfigUtf8?.fill(0)
                }
                is CardDetailBytes -> {
                    title = detail.title
                    username = detail.cardholder
                    secret = detail.numberUtf8.decodeToString()
                    expMonth = detail.expMonth
                    expYear = detail.expYear
                    cvv = detail.cvvUtf8.decodeToString()
                    pin = detail.pinUtf8.decodeToString()
                    extra = detail.notesUtf8.decodeToString()
                    detail.numberUtf8.fill(0)
                    detail.cvvUtf8.fill(0)
                    detail.pinUtf8.fill(0)
                    detail.notesUtf8.fill(0)
                }
                is NoteDetailBytes -> {
                    title = detail.title
                    secret = detail.contentUtf8.decodeToString()
                    detail.contentUtf8.fill(0)
                }
            }
            loadingExisting = false
        }.onFailure { t ->
            loadingExisting = false
            loadFailed = true
            errorMsg = t.cleanUserMessage("Failed decrypting existing entry. Saving is paused to protect your data.")
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            secret = ""
            extra = ""
            cvv = ""
            pin = ""
        }
    }

    val strength = remember(secret, category) {
        if (category == "password" && secret.isNotEmpty()) {
            runCatching { container.engine.scorePassword(secret.encodeToByteArray()) }.getOrNull()
        } else {
            null
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Text(
                text = if (existing == null) "New ${category.replaceFirstChar { it.uppercase() }}" else "Edit ${existing.title}",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        }

        if (loadingExisting) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                CircularProgressIndicator(modifier = Modifier.height(18.dp).width(18.dp), strokeWidth = 2.dp)
                Text(
                    text = "Decrypting existing entry…",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        OutlinedTextField(
            value = title,
            onValueChange = { title = it; errorMsg = null },
            label = {
                Text(
                    when (category) {
                        "password" -> "Website / Service"
                        "backup" -> "Platform Name"
                        else -> "Title"
                    },
                )
            },
            modifier = Modifier.fillMaxWidth(),
        )

        when (category) {
            "password" -> {
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text("Username / Email") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                    keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
                SecurePasswordField(
                    value = secret,
                    onValueChange = { secret = it; breachNote = null },
                    label = "Password",
                    imeAction = ImeAction.Next,
                    keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                )
                if (strength != null) {
                    Text("Strength: ${strength.score}/100 (${strength.label}) · ${strength.crackTime}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { showGenerator = true },
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.weight(1f).height(48.dp),
                    ) { Text("Generate", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    OutlinedButton(
                        onClick = {
                            if (secret.isEmpty()) return@OutlinedButton
                            val bytes = secret.encodeToByteArray()
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    runCatching { container.engine.checkBreachForCandidate(epoch, bytes.copyOf()) }
                                }
                                bytes.fill(0)
                                breachNote = res.fold(
                                    onSuccess = {
                                        if (it.breached) "BREACHED ${it.count} times in HIBP!"
                                        else if (!it.reachable) "HIBP unreachable."
                                        else "No known breach found."
                                    },
                                    onFailure = { it.cleanUserMessage("Blocked by Strict Offline Mode") },
                                )
                            }
                        },
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier.weight(1f).height(48.dp),
                    ) { Text("Check Leak", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
                breachNote?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
                OutlinedTextField(
                    value = extra,
                    onValueChange = { extra = it },
                    label = { Text("Notes (optional)") },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
                )
            }
            "card" -> {
                OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("Cardholder Name") }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = secret, onValueChange = { secret = it }, label = { Text("Card Number (Luhn checked)") }, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = expMonth, onValueChange = { expMonth = it }, label = { Text("MM") }, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = expYear, onValueChange = { expYear = it }, label = { Text("YYYY") }, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = cvv, onValueChange = { cvv = it }, label = { Text("CVV") }, modifier = Modifier.weight(1f))
                }
                SecurePasswordField(
                    value = pin,
                    onValueChange = { pin = it },
                    label = "PIN (optional)",
                    imeAction = ImeAction.Next,
                    keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Down) }),
                )
                OutlinedTextField(value = extra, onValueChange = { extra = it }, label = { Text("Notes (optional)") }, minLines = 2, modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus())
            }
            "note" -> {
                OutlinedTextField(
                    value = secret,
                    onValueChange = { secret = it },
                    label = { Text("Encrypted Note Content") },
                    minLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            "backup" -> {
                OutlinedTextField(
                    value = secret,
                    onValueChange = { secret = it },
                    label = { Text("Backup codes (one per line)") },
                    minLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        if (errorMsg != null) {
            Text(errorMsg!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        }

        Button(
            onClick = {
                val secBytes = secret.encodeToByteArray()
                val extraBytes = extra.encodeToByteArray()
                val cvvBytes = cvv.encodeToByteArray()
                val pinBytes = pin.encodeToByteArray()
                try {
                    when (category) {
                        "password" -> container.engine.savePassword(
                            epoch,
                            PasswordInputBytes(
                                id = existing?.rowId?.toLongOrNull(),
                                website = title.trim(),
                                username = username.trim(),
                                passwordUtf8 = secBytes.copyOf(),
                                notesUtf8 = extraBytes.copyOf(),
                                totpInputUtf8 = null,
                                overwrite = existing != null,
                            ),
                        )
                        "card" -> container.engine.saveCard(
                            epoch,
                            CardInputBytes(
                                id = existing?.rowId,
                                title = title.trim(),
                                cardholder = username.trim(),
                                numberUtf8 = secBytes.copyOf(),
                                expMonth = expMonth.trim(),
                                expYear = expYear.trim(),
                                cvvUtf8 = cvvBytes.copyOf(),
                                pinUtf8 = pinBytes.copyOf(),
                                notesUtf8 = extraBytes.copyOf(),
                                overwrite = existing != null,
                            ),
                        )
                        "note" -> container.engine.saveNote(
                            epoch,
                            existing?.rowId?.toLongOrNull(),
                            title.trim(),
                            secBytes.copyOf(),
                            existing != null,
                        )
                        "backup" -> {
                            val lines = secret.lines().map { it.trim() }.filter { it.isNotEmpty() }.map { it.encodeToByteArray() }
                            container.engine.createBackupPlatform(epoch, title.trim(), null, lines)
                        }
                    }
                    onSaved()
                } catch (t: Throwable) {
                    errorMsg = t.cleanUserMessage("Failed saving entry")
                } finally {
                    secBytes.fill(0)
                    extraBytes.fill(0)
                    cvvBytes.fill(0)
                    pinBytes.fill(0)
                }
            },
            enabled = !loadingExisting && !loadFailed,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp),
        ) {
            Text("Save Encrypted")
        }
        Spacer(modifier = Modifier.height(120.dp))
    }

    if (showGenerator) {
        PasswordGeneratorSheet(
            container = container,
            captureProtection = settings.captureProtection,
            initialLength = 20,
            onUsePassword = { generated ->
                secret = generated.decodeToString()
                generated.fill(0)
                breachNote = null
                showGenerator = false
            },
            onDismiss = { showGenerator = false },
        )
    }
}
