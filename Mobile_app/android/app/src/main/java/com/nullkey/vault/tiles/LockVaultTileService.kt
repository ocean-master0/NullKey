package com.nullkey.vault.tiles

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.nullkey.vault.NullKeyApp

/**
 * Quick Settings Tile: instantly locks NullKey & clears sensitive clipboard with zero lock-screen leak.
 */
class LockVaultTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        qsTile?.apply {
            state = if ((application as NullKeyApp).container.isUnlocked.value) {
                Tile.STATE_ACTIVE
            } else {
                Tile.STATE_INACTIVE
            }
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        (application as NullKeyApp).container.lockVault()
        qsTile?.apply {
            state = Tile.STATE_INACTIVE
            updateTile()
        }
    }
}
