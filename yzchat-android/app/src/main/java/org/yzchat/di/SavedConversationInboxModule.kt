package org.yzchat.di

import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import org.yzchat.data.repository.RoomSavedConversationInbox
import org.yzchat.data.repository.SavedConversationInbox

@Module
@InstallIn(SingletonComponent::class)
abstract class SavedConversationInboxModule {
    @Binds
    abstract fun bindSavedConversationInbox(implementation: RoomSavedConversationInbox): SavedConversationInbox
}
