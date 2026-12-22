plugins {
    `java-library`
    signing
    id("com.vanniktech.maven.publish") version "0.37.0"
}

group = "dev.pidue"
// A release is made with -PreleaseVersion=1.0.0 (RELEASING.md).
val releaseVersion = providers.gradleProperty("releaseVersion").orNull
version = releaseVersion ?: "1.0.0-SNAPSHOT"

repositories { mavenCentral() }

dependencies {
    // AES-CMAC for the key derivation of security mode 7: the JDK has none
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")

    testImplementation("org.junit.jupiter:junit-jupiter:6.1.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    toolchain { languageVersion = JavaLanguageVersion.of(21) }
}

tasks.compileJava {
    options.release = 11
    options.encoding = "UTF-8"
}

tasks.compileTestJava { options.encoding = "UTF-8" }

tasks.test { useJUnitPlatform() }

tasks.javadoc { (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:none", true) }

// The licence travels with every jar.
tasks.withType<Jar>().configureEach {
    metaInf { from("LICENSE", "NOTICE") }
}

tasks.jar { manifest { attributes("Automatic-Module-Name" to "dev.pidue.jmbus") } }

// Maven Central. An upload waits on central.sonatype.com until a person
// presses Publish there, because a version cannot be changed or removed later.
mavenPublishing {
    publishToMavenCentral(automaticRelease = false)
    if (releaseVersion != null) signAllPublications()
    pom {
        name = "jmbus (Pidue)"
        description = "Java library that decodes wired and wireless M-Bus messages and reads meters over TCP. Based on jMBus 3.3.0 by Fraunhofer ISE."
        inceptionYear = "2026"
        url = "https://github.com/pidue/jmbus"
        licenses {
            license {
                name = "Mozilla Public License, Version 2.0"
                url = "https://www.mozilla.org/en-US/MPL/2.0/"
            }
        }
        developers { developer { id = "pidue"; name = "Paolo Ferracin"; url = "https://github.com/pidue" } }
        scm {
            url = "https://github.com/pidue/jmbus"
            connection = "scm:git:https://github.com/pidue/jmbus.git"
            developerConnection = "scm:git:ssh://git@github.com/pidue/jmbus.git"
        }
    }
}

// gpg signs, so neither the key nor its passphrase is in a file of Gradle's.
signing { useGpgCmd() }
