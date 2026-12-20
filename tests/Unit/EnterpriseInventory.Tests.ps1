BeforeAll {
    $script:assertInventory = Join-Path $PSScriptRoot '../../tools/Assert-AdoScopeInventory.ps1'
    $script:auditor = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
    $script:reader = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
    $script:alpha = '11111111-1111-1111-1111-111111111111'
    $script:beta = '22222222-2222-2222-2222-222222222222'
    $script:endpoint = '33333333-3333-3333-3333-333333333333'
    $script:repo = '44444444-4444-4444-4444-444444444444'
}

Describe 'Assert-AdoScopeInventory' {
    BeforeEach {
        $script:inventory = @{
            ActorId = $auditor
            Projects = @($alpha, $beta)
            Resources = @(
                @{ Collection = 'ServiceConnections'; ProjectId = $alpha; Id = $endpoint }
                @{ Collection = 'Environments'; ProjectId = $alpha; Id = '7' }
                @{ Collection = 'Repositories'; ProjectId = $beta; Id = $repo }
                @{ Collection = 'BuildDefinitions'; ProjectId = $beta; Id = '42' }
            )
        }
        $collections = @{
            Projects = @{ Status = 'Ok'; Items = @(@{ id = $beta }, @{ id = $alpha }) }
            ServiceConnections = @{ Status = 'Ok'; Items = @(@{ _project = @{ id = $alpha }; id = $endpoint }) }
            Environments = @{ Status = 'Ok'; Items = @(
                @{ _project = @{ id = $alpha }; id = 7 }
                @{ _project = @{ id = $beta }; id = 7 }
            ) }
            # Same shapes as the collectors: Repositories and BuildDefinitions keep the API's project.
            Repositories = @{ Status = 'Ok'; Items = @(@{ project = @{ id = $beta }; id = $repo }) }
            BuildDefinitions = @{ Status = 'Ok'; Items = @(@{ project = @{ id = $beta }; id = 42L }) }
        }
        $script:context = @{ SchemaVersion = 1; Collections = $collections }
    }

    It 'accepts the approved actor, unordered project set and project-scoped targets silently' {
        @(& $assertInventory -Context $context -Inventory $inventory -ActorId $auditor.ToUpperInvariant()).Count | Should -Be 0
    }

    It 'checks identity even when both actors see exactly the same inventory' {
        { & $assertInventory $context $inventory $reader } | Should -Throw '*ActorId*'
        $inventory.ActorId = $reader
        @(& $assertInventory $context $inventory $reader).Count | Should -Be 0
    }

    It 'does not require unrequested collections' {
        $inventory.Remove('Resources')
        $collections.Remove('Repositories')
        @(& $assertInventory $context $inventory $auditor).Count | Should -Be 0
    }

    It 'rejects a project silently omitted from an Ok response' {
        $collections.Projects.Items = @(@{ id = $alpha })
        { & $assertInventory $context $inventory $auditor } | Should -Throw '*Missing project*'
    }

    It 'rejects extra and repeated project IDs' {
        $collections.Projects.Items += @{ id = '55555555-5555-5555-5555-555555555555' }
        { & $assertInventory $context $inventory $auditor } | Should -Throw '*Unexpected project*'
        $collections.Projects.Items[2].id = $alpha
        { & $assertInventory $context $inventory $auditor } | Should -Throw '*Duplicate collected project*'
    }

    It 'rejects a missing or incomplete <collection> despite otherwise matching evidence' -ForEach @(
        @{ collection = 'Projects' }
        @{ collection = 'ServiceConnections' }
        @{ collection = 'Repositories' }
        @{ collection = 'Environments' }
        @{ collection = 'BuildDefinitions' }
    ) {
        $collections[$collection].Status = 'Partial'
        { & $assertInventory $context $inventory $auditor } | Should -Throw "*$collection*"
        $collections.Remove($collection)
        { & $assertInventory $context $inventory $auditor } | Should -Throw "*$collection*"
    }

    It 'does not accept an omitted target with the same ID in another project' {
        $collections.Environments.Items = @($collections.Environments.Items[1])
        { & $assertInventory $context $inventory $auditor } | Should -Throw '*Missing resource*Environments*'
    }

    It 'rejects an ambiguous target in an Ok response' {
        $collections.BuildDefinitions.Items += $collections.BuildDefinitions.Items[0]
        { & $assertInventory $context $inventory $auditor } | Should -Throw '*Ambiguous resource*BuildDefinitions*'
    }

    It 'rejects malformed or incomplete inventory: <reason>' -ForEach @(
        @{ reason = 'no actor'; change = { $inventory.Remove('ActorId') } }
        @{ reason = 'invalid actor'; change = { $inventory.ActorId = 'auditor' } }
        @{ reason = 'no projects'; change = { $inventory.Projects = @() } }
        @{ reason = 'scalar project'; change = { $inventory.Projects = $alpha } }
        @{ reason = 'invalid project'; change = { $inventory.Projects[0] = 'alpha' } }
        @{ reason = 'duplicate project'; change = { $inventory.Projects += $alpha } }
        @{ reason = 'misspelled key'; change = { $inventory.Resource = @() } }
        @{ reason = 'null resources'; change = { $inventory.Resources = $null } }
        @{ reason = 'unsupported collection'; change = { $inventory.Resources[0].Collection = 'Projects' } }
        @{ reason = 'missing target id'; change = { $inventory.Resources[0].Remove('Id') } }
        @{ reason = 'duplicate target'; change = { $inventory.Resources += $inventory.Resources[0] } }
    ) {
        & $change
        { & $assertInventory $context $inventory $auditor } | Should -Throw
    }
}
