// EDC's control plane as released on Maven Central, with DCP: what
// `edc_and_this_control_plane_negotiate_with_dcp` in ../dcp_auth.rs runs
// against. Needs Java 17 or later:
//
//   gradle installDist
plugins {
    application
}

dependencies {
    runtimeOnly("org.eclipse.edc:controlplane-dcp-bom:1.0.0")
    // To put the token service's secret in its in-memory vault.
    runtimeOnly("org.eclipse.edc:secrets-api:1.0.0")
}

application {
    mainClass.set("org.eclipse.edc.boot.system.runtime.BaseRuntime")
}
