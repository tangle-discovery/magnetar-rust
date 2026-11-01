#!/usr/bin/env python3
"""Use the checked capsule unpacker on the separate final4712 packet."""
import pathlib
D=pathlib.Path(__file__).resolve().parent
s=(D/'unpack-evidence.py').read_text().replace('native-manifest.json','final-native-manifest.json')
exec(compile(s,'final-native-evidence-unpacker','exec'),{'__file__':str(D/'unpack-evidence.py'),'__name__':'__main__'})
