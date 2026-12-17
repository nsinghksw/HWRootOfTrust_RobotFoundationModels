#!/usr/bin/env bash
# Download the public model releases measured in the paper, pinned to the revisions used.
set -euo pipefail
DIR=${HWROT_ARTIFACTS:-/opt/hwrot/artifacts}
get() {  # repo revision dest files...
  local repo=$1 rev=$2 dest=$3; shift 3
  mkdir -p "$DIR/$dest"
  for f in "$@"; do
    [ -f "$DIR/$dest/$f" ] && continue
    curl -L --fail -o "$DIR/$dest/$f.part" "https://huggingface.co/$repo/resolve/$rev/$f"
    mv "$DIR/$dest/$f.part" "$DIR/$dest/$f"
  done
}
get openvla/openvla-7b 47a0ec7fc4ec123775a391911046cf33cf9ed83f openvla-7b \
  README.md added_tokens.json config.json configuration_prismatic.py generation_config.json \
  model-00001-of-00003.safetensors model-00002-of-00003.safetensors model-00003-of-00003.safetensors \
  model.safetensors.index.json modeling_prismatic.py preprocessor_config.json processing_prismatic.py \
  processor_config.json special_tokens_map.json tokenizer.json tokenizer.model tokenizer_config.json
get lerobot/smolvla_base 5e8d12a6e2975b0e5e5fce7c8caf47c371d257b6 smolvla_base \
  README.md config.json model.safetensors policy_postprocessor.json \
  policy_postprocessor_step_0_unnormalizer_processor.safetensors policy_preprocessor.json \
  policy_preprocessor_step_5_normalizer_processor.safetensors
