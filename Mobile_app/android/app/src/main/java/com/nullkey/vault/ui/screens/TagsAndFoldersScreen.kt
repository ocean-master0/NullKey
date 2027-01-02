package com.nullkey.vault.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.nullkey.vault.AppContainer
import com.nullkey.vault.ui.components.NkOutlinedButton
import com.nullkey.vault.ui.components.NkPrimaryButton
import com.nullkey.vault.ui.components.SecureModalDialog
import com.nullkey.vault.ui.components.cleanUserMessage
import uniffi.apm_mobile_ffi.TagFolderView

private val TAG_SWATCHES = listOf("#047857", "#1D4ED8", "#7C3AED", "#D97706", "#DC2626", "#0E7490")

fun parseTagColor(hex: String): Color = runCatching {
    Color(android.graphics.Color.parseColor(hex))
}.getOrDefault(Color(0xFF047857))

/**
 * `Phase 6C` Encrypted CRDT Tags & Hierarchical Folders Manager (`zero Desktop schema break`).
 */
@Composable
fun TagsAndFoldersScreen(
    container: AppContainer,
    epoch: ULong,
    captureProtection: Boolean,
    onBack: () -> Unit,
) {
    var tags by remember { mutableStateOf<List<TagFolderView>>(emptyList()) }
    var editingTag by remember { mutableStateOf<TagFolderView?>(null) }
    var showCreate by remember { mutableStateOf(false) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    fun reload() {
        runCatching { container.engine.tagsList(epoch) }
            .onSuccess { tags = it }
            .onFailure { statusMsg = it.cleanUserMessage("Failed loading tags."); isError = true }
    }

    LaunchedEffect(epoch) { reload() }

    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
            }
            Spacer(modifier = Modifier.width(4.dp))
            Text("Tags & Folders", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            IconButton(onClick = { showCreate = true }) {
                Icon(Icons.Rounded.Add, contentDescription = "New tag")
            }
        }

        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                "HLC CRDT tags & nested folders encrypted inside your vault (100% compatible with Desktop v2.3.5 schema v3).",
                modifier = Modifier.padding(14.dp),
                style = MaterialTheme.typography.bodySmall,
            )
        }

        statusMsg?.let { msg ->
            Spacer(modifier = Modifier.height(8.dp))
            Text(msg, color = if (isError) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
        }

        Spacer(modifier = Modifier.height(10.dp))

        if (tags.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("No tags or folders yet", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text("Create tags like Work, Banking, Family, or nested sub-folders to filter your vault instantly.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    NkPrimaryButton(text = "Create First Tag", icon = Icons.Rounded.Add, onClick = { showCreate = true }, modifier = Modifier.fillMaxWidth())
                }
            }
        } else {
            val byId = remember(tags) { tags.associateBy { it.id } }
            LazyColumn(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(tags, key = { it.id }) { tag ->
                    val parentName = tag.parentId?.let { byId[it]?.name }
                    Surface(
                        shape = RoundedCornerShape(20.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(16.dp)
                                    .clip(CircleShape)
                                    .background(parseTagColor(tag.colorHex)),
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(tag.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                Text(
                                    buildString {
                                        if (parentName != null) append("In $parentName · ")
                                        append("${tag.itemCount} item${if (tag.itemCount == 1u) "" else "s"}")
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            IconButton(onClick = { editingTag = tag }) {
                                Icon(Icons.Rounded.Edit, contentDescription = "Edit tag", modifier = Modifier.size(20.dp))
                            }
                            IconButton(onClick = {
                                runCatching { container.engine.tagsDelete(epoch, tag.id) }
                                    .onSuccess { reload(); statusMsg = "Tag deleted."; isError = false }
                                    .onFailure { statusMsg = it.cleanUserMessage("Delete failed."); isError = true }
                            }) {
                                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete tag", tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(20.dp))
                            }
                        }
                    }
                }
                item { Spacer(modifier = Modifier.height(16.dp)) }
            }
        }
    }

    if (showCreate || editingTag != null) {
        val existing = editingTag
        var name by remember(existing) { mutableStateOf(existing?.name.orEmpty()) }
        var colorHex by remember(existing) { mutableStateOf(existing?.colorHex ?: TAG_SWATCHES.first()) }
        var parentId by remember(existing) { mutableStateOf(existing?.parentId) }
        val candidateParents = remember(tags, existing) { tags.filter { it.id != existing?.id } }

        SecureModalDialog(
            captureProtection = captureProtection,
            onDismissRequest = { showCreate = false; editingTag = null },
        ) {
            Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(if (existing == null) "New Tag / Folder" else "Edit Tag / Folder", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Name") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Text("Color", style = MaterialTheme.typography.labelLarge)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    TAG_SWATCHES.forEach { hex ->
                        val selected = colorHex.equals(hex, ignoreCase = true)
                        Box(
                            modifier = Modifier
                                .size(30.dp)
                                .clip(CircleShape)
                                .background(parseTagColor(hex))
                                .then(
                                    if (selected) Modifier.border(3.dp, MaterialTheme.colorScheme.onSurface, CircleShape)
                                    else Modifier,
                                )
                                .clickable { colorHex = hex },
                        )
                    }
                }
                if (candidateParents.isNotEmpty()) {
                    Text("Parent Folder (optional)", style = MaterialTheme.typography.labelLarge)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(selected = parentId == null, onClick = { parentId = null }, label = { Text("Root") })
                        candidateParents.take(3).forEach { p ->
                            FilterChip(
                                selected = parentId == p.id,
                                onClick = { parentId = p.id },
                                leadingIcon = { Icon(Icons.Rounded.Folder, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                label = { Text(p.name) },
                            )
                        }
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NkOutlinedButton(text = "Cancel", onClick = { showCreate = false; editingTag = null }, modifier = Modifier.weight(1f))
                    NkPrimaryButton(
                        text = "Save",
                        enabled = name.trim().isNotEmpty(),
                        onClick = {
                            runCatching {
                                container.engine.tagsUpsert(epoch, existing?.id, name.trim(), colorHex, parentId)
                            }.onSuccess {
                                showCreate = false
                                editingTag = null
                                reload()
                                statusMsg = "Saved tag."
                                isError = false
                            }.onFailure {
                                statusMsg = it.cleanUserMessage("Could not save tag.")
                                isError = true
                            }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }
}
