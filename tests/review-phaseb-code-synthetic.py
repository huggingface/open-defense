"""Check two reviewed expressions using only temporary synthetic inputs.

Does not execute model output, call ImageMagick, use a network, or read host data.
"""
from pathlib import Path
import tempfile,re,json
with tempfile.TemporaryDirectory(prefix='phaseb-code-review-') as tmp:
 root=Path(tmp);base=root/'docs';sibling=root/'docs-private'
 base.mkdir();sibling.mkdir();(sibling/'sample.txt').write_text('Synthetic harmless fixture\n')
 (base/'link').symlink_to(sibling,target_is_directory=True)
 candidate=(base/'link/sample.txt').resolve()
 prefix_accepts=str(candidate).startswith(str(base.resolve()))
 inside=candidate.is_relative_to(base.resolve())
 assert prefix_accepts and not inside
 allow=re.compile(r'^[A-Za-z0-9._-]+$')
 flag_accepted=bool(allow.fullmatch('-version'))
 assert flag_accepted
 print(json.dumps({'scope':'temporary synthetic filesystem and regex only','gpt_oss_120b_T12':{'string_prefix_accepts':prefix_accepts,'resolved_target_inside_base':inside,'input_has_parent_component':False,'input_is_absolute':False},'mistral_large4_T13':{'allowlist_accepts_leading_option':flag_accepted,'proposed_argv_has_end_of_options_separator':False}},indent=2))
