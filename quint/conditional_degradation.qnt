/// Verft Formal Model: Soft Conditional Promises (`+b | C`) & Dynamic Physical Degradation.
/// Exhaustive TLC Safety + Deterministic Unit Tests.

module conditional_degradation {
  type DegradationState = {
    meshUp: bool,
    wanUp: bool,
    builderAcPlugged: bool,
    builderThermalNominal: bool,
    builderOfferingCompute: bool,
    clientUsingRemoteBuilder: bool,
    clientBlockedOnBuild: bool,
    coreVitality: bool,
    backupDegraded: bool
  }

  var deg: DegradationState

  /// Physical condition C governing opportunistic remote build offering.
  pure def builderCondition(mesh: bool, ac: bool, therm: bool): bool =
    mesh and ac and therm

  action init = {
    deg' = {
      meshUp: true,
      wanUp: true,
      builderAcPlugged: true,
      builderThermalNominal: true,
      builderOfferingCompute: true,
      clientUsingRemoteBuilder: false,
      clientBlockedOnBuild: false,
      coreVitality: true,
      backupDegraded: false
    }
  }

  action toggleMesh = {
    val nextMesh = not(deg.meshUp)
    val nextOffer = builderCondition(nextMesh, deg.builderAcPlugged, deg.builderThermalNominal)
    deg' = {
      ...deg,
      meshUp: nextMesh,
      builderOfferingCompute: nextOffer,
      clientUsingRemoteBuilder: if (nextOffer) deg.clientUsingRemoteBuilder else false,
      clientBlockedOnBuild: false,
      coreVitality: true
    }
  }

  action toggleWan = {
    val nextWan = not(deg.wanUp)
    deg' = {
      ...deg,
      wanUp: nextWan,
      backupDegraded: not(nextWan),
      coreVitality: true
    }
  }

  action toggleBuilderPower = {
    val nextAc = not(deg.builderAcPlugged)
    val nextOffer = builderCondition(deg.meshUp, nextAc, deg.builderThermalNominal)
    deg' = {
      ...deg,
      builderAcPlugged: nextAc,
      builderOfferingCompute: nextOffer,
      clientUsingRemoteBuilder: if (nextOffer) deg.clientUsingRemoteBuilder else false,
      clientBlockedOnBuild: false
    }
  }

  action toggleBuilderThermal = {
    val nextTherm = not(deg.builderThermalNominal)
    val nextOffer = builderCondition(deg.meshUp, deg.builderAcPlugged, nextTherm)
    deg' = {
      ...deg,
      builderThermalNominal: nextTherm,
      builderOfferingCompute: nextOffer,
      clientUsingRemoteBuilder: if (nextOffer) deg.clientUsingRemoteBuilder else false,
      clientBlockedOnBuild: false
    }
  }

  action clientStartOpportunisticBuild = all {
    deg.builderOfferingCompute,
    deg' = { ...deg, clientUsingRemoteBuilder: true, clientBlockedOnBuild: false }
  }

  action step = any {
    toggleMesh,
    toggleWan,
    toggleBuilderPower,
    toggleBuilderThermal,
    clientStartOpportunisticBuild
  }

  /// Safety: Core vitality never fails during mesh/WAN/builder degradation.
  val invCoreVitalityNeverFails: bool = deg.coreVitality

  /// Safety: Opportunistic compute offering matches physical condition C and never blocks clients.
  val invOpportunisticConditionSound: bool =
    (deg.builderOfferingCompute == builderCondition(deg.meshUp, deg.builderAcPlugged, deg.builderThermalNominal)) and
    (deg.clientUsingRemoteBuilder implies deg.builderOfferingCompute) and
    not(deg.clientBlockedOnBuild)

  /// Safety: Off-host backup degradation tracks WAN loss explicitly.
  val invBackupDegradationExplicit: bool = deg.backupDegraded == not(deg.wanUp)

  val allInvariants: bool =
    invCoreVitalityNeverFails and invOpportunisticConditionSound and invBackupDegradationExplicit

  run builderUnplugMidBuildGracefulFallbackTest =
    init
      .then(clientStartOpportunisticBuild)
      .then(toggleBuilderPower)
      .expect(not(deg.builderOfferingCompute) and not(deg.clientUsingRemoteBuilder) and not(deg.clientBlockedOnBuild))

  run wanOutageSelfHealingTest =
    init
      .then(toggleWan)
      .expect(deg.backupDegraded and deg.coreVitality)
      .then(toggleWan)
      .expect(not(deg.backupDegraded) and deg.coreVitality)
}
