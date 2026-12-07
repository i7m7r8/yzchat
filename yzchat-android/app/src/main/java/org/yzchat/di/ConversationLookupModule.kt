package org.yzchat.di

import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import org.yzchat.data.repository.ConversationLookup
import org.yzchat.data.repository.RoomConversationLookup

@Module
@InstallIn(SingletonComponent::class)
abstract class ConversationLookupModule {
    @Binds
    abstract fun bindConversationLookup(implementation: RoomConversationLookup): ConversationLookup
}
