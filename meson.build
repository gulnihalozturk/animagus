project('animagus', 'c',
  version: '0.1.0',
  default_options: ['c_std=c11', 'warning_level=3'])

cc = meson.get_compiler('c')
# Apple's assembler needs a translated copy of the Linux assembly. The
# translation adds the underscores itself.
translate_asm = host_machine.system() == 'darwin' and \
  host_machine.cpu_family() == 'aarch64'
conf = configuration_data()
conf.set10('SYMBOLS_HAVE_UNDERSCORE_PREFIX',
  not translate_asm and cc.symbols_have_underscore_prefix())
configure_file(output: 'cbconfig.h', configuration: conf)

public_inc = include_directories('include')
root_inc = include_directories('src', 'third_party/linux-kernel')
build_inc = include_directories('.')
local_c_args = ['-Wall', '-Wextra', '-Wpedantic', '-Werror',
                '-fno-strict-aliasing', '-fwrapv']
arch_c_args = []

animagus_sources = [
  'src/animagus.c',
  'src/animagus_derived.c',
  'src/util.c',
  'src/aes.c',
  'src/animagus_ctr.c',
  'src/sha3.c',
  'src/hmac_sha3.c',
  'third_party/linux-kernel/aes_ti.c',
]

if host_machine.cpu_family() == 'x86_64'
  animagus_sources += 'third_party/linux-kernel/x86_64/aesni-intel_asm.S'
elif host_machine.cpu_family() == 'aarch64'
  animagus_sources += 'src/sha3_arm64.c'
  if translate_asm
    animagus_sources += custom_target('aes-ce',
      input: 'third_party/linux-kernel/aarch64/aes-ce.S',
      output: 'aes-ce.s',
      command: [find_program('python3'), files('benchmark/macho_asm.py'),
        '@INPUT@', '@OUTPUT@', cc.cmd_array(), '-mcpu=apple-m1',
        '-I' + meson.current_source_dir() / 'src',
        '-I' + meson.current_build_dir()])
  else
    animagus_sources += 'third_party/linux-kernel/aarch64/aes-ce.S'
  endif
  # The unchanged Linux assembly uses GNU named variadic preprocessor macros.
  arch_c_args += '-Wno-variadic-macros'
endif

libanimagus = static_library('animagus', animagus_sources,
  include_directories: [public_inc, root_inc, build_inc],
  c_args: local_c_args + arch_c_args)

animagus_dep = declare_dependency(
  include_directories: public_inc,
  link_with: libanimagus)

subdir('tests')
subdir('benchmark')
