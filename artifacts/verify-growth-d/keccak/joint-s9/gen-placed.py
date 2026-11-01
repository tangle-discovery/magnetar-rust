#!/usr/bin/env python3
"""Reserve ABI a0 for the final lane0 in the already checked joint guest.

The source transformations below specialize the emitting allocator, rather
than rewriting guest output. They are guarded by exact anchor counts. The
ordinary symbolic/QEMU/count gates must validate the resulting whole source.
"""
import inspect,pathlib
D=pathlib.Path(__file__).resolve().parent
source=(D/'gen-joint.py').read_text()
anchor="    final=js.allocate(g,roots,final['schedule'],[ctx['LOC'][i] for i in range(25)])"
assert source.count(anchor)==1
replacement='''    # Reserve x10 until lane0's final RC operation, after all other chi work.
    allocator_source=inspect.getsource(js.allocate)
    allocator_source=allocator_source.replace("    uses=collections.defaultdict(collections.deque)","    reserved={'x10'}\\n    uses=collections.defaultdict(collections.deque)")
    allocator_source=allocator_source.replace('if not free:', 'if not (free-reserved):')
    allocator_source=allocator_source.replace('n not in protected]', "n not in protected and loc[n] not in reserved]")
    allocator_source=allocator_source.replace('r=min(free,key=', 'r=min(free-reserved,key=')
    anchor="        if dead:\\n            dst=loc[dead[0]]"
    replacement="        for a in dead:\\n            if loc[a]=='x10':drop(a)\\n        dead=[a for a in dead if a in loc]\\n        if n==roots[0]:\\n            assert 'x10' in free\\n            dst='x10';free.remove(dst)\\n        elif dead:\\n            dst=loc[dead[0]]"
    assert allocator_source.count(anchor)==1
    allocator_source=allocator_source.replace(anchor,replacement)
    allocator_source=allocator_source.replace('for a in dead[1:]:drop(a)', 'for a in dead:drop(a)')
    allocation_context=vars(js).copy();exec(compile(allocator_source,'preferred-final-allocator','exec'),allocation_context)
    schedule=final['schedule'];schedule=[n for n in schedule if n!=roots[0]]+[roots[0]]
    final=allocation_context['allocate'](g,roots,schedule,[ctx['LOC'][i] for i in range(25)])'''
source=source.replace(anchor,replacement)
anchor='    ctx[\'state\']=ctx[\'ref_round\'](state,23)'
assert source.count(anchor)==1
source=source.replace(anchor,"    suffix=suffix.replace(\"if loc in ['x10','x11','x17']:\",\"if loc in ['x10','x11','x17'] and not (loc=='x10' and lane==0):\")\n"+anchor)
exec(compile(source,'joint-placed-generator','exec'),{'__file__':str(D/'gen-joint.py'),'__name__':'__main__','inspect':inspect})
