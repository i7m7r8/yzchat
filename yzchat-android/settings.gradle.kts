pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "yzchat"

include(":app")
include(":yzchat-ffi")
project(":yzchat-ffi").projectDir = file("../crates/yzchat-ffi")
