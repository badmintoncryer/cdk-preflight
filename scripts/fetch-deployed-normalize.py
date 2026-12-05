"""fetch-deployed.sh の補助: GetTemplate の TemplateBody（JSON のオブジェクト、または YAML の文字列）を JSON にし、
パラメータの Default をスタックに実際に渡された値に置き換えて標準出力に書く。

  python3 -I fetch-deployed-normalize.py <template-body.json> <parameters.json>
"""
import json
import sys

import yaml


class _Loader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    name = 'Ref' if suffix == 'Ref' else ('Fn::' + suffix)
    if isinstance(node, yaml.ScalarNode):
        v = loader.construct_scalar(node)
        if suffix == 'GetAtt' and isinstance(v, str):
            v = v.split('.', 1)
    elif isinstance(node, yaml.SequenceNode):
        v = loader.construct_sequence(node, deep=True)
    else:
        v = loader.construct_mapping(node, deep=True)
    return {name: v}


_Loader.add_multi_constructor('!', _tag)


def main():
    body = json.load(open(sys.argv[1]))
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            body = yaml.load(body, Loader=_Loader)
    if not isinstance(body, dict) or not isinstance(body.get('Resources'), dict):
        sys.exit(1)
    params = json.load(open(sys.argv[2])) or []
    decl = body.get('Parameters') or {}
    for p in params:
        k = p.get('ParameterKey')
        if k not in decl or not isinstance(decl[k], dict):
            continue
        v = p.get('ResolvedValue', p.get('ParameterValue'))
        if v is None or v == '****':
            decl[k].pop('Default', None)
        else:
            decl[k]['Default'] = v
            if 'ResolvedValue' in p:
                # SSM 型のままだとエンジンはパラメータ名として読む。解決後の値を素の String として渡す
                decl[k]['Type'] = 'CommaDelimitedList' if 'List<' in str(decl[k].get('Type', '')) else 'String'
    json.dump(body, sys.stdout)


main()
