package shaclvacuousshape

import "testing"

func TestUpgrade_DanglingSeverityOnNonShape(t *testing.T) {
	t.Parallel()
	d := &detector{}

	bad := []byte(`<urn:uuid:0193c8a0-af18-7000-8000-000000000301>
    a ocel:Event ;
    rdfs:label "Phase 0 Blackout" ;
    sh:severity sh:Violation .
`)
	if got := d.Detect("ontology/a.ttl", bad); len(got) != 1 || got[0].Line != 4 {
		t.Fatalf("dangling sh:severity want 1 at line 4, got %+v", got)
	}
	good := []byte(`ex:GateShape a sh:NodeShape ;
    sh:targetClass ex:Event ;
    sh:minCount 1 ;
    sh:severity sh:Violation .
`)
	if got := d.Detect("ontology/a.ttl", good); len(got) != 0 {
		t.Fatalf("valid shape severity falsely flagged: %+v", got)
	}
}
