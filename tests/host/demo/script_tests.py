#!/usr/bin/env python3
"""Contratos del guion de demo y del escenario que lo teclea.

Lo que estas pruebas cubren es el modo de fallo que solo aparece en la mesa: un
comando del guion que no se puede teclear, un marcador que no compila como
regex, o un argv de QEMU sin el scanout correcto. Todo eso se ve recien cuando
hay gente mirando, y ahi ya es tarde.

No arrancan QEMU ni tocan las imagenes.
"""

from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))

from demo import script as demo_script          # noqa: E402
from demo.stage import Stage, keystrokes        # noqa: E402


class ScriptContracts(unittest.TestCase):
    def test_every_command_is_typeable(self):
        """Un caracter sin mapa QKeyCode dejaria el comando a medias en vivo."""
        for beat in demo_script.PROFILES['full']:
            if beat.send is None:
                continue
            with self.subTest(beat=beat.key):
                keys = keystrokes(beat.send)
                self.assertEqual(len(keys), len(beat.send))

    def test_every_expect_compiles(self):
        for beat in demo_script.PROFILES['full']:
            if beat.expect is None:
                continue
            with self.subTest(beat=beat.key):
                re.compile(beat.expect)

    def test_fault_patterns_compile(self):
        for pattern in demo_script.FAULT_PATTERNS:
            re.compile(pattern)

    def test_beat_keys_are_unique(self):
        keys = [b.key for b in demo_script.PROFILES['full']]
        self.assertEqual(len(keys), len(set(keys)))

    def test_views_are_known(self):
        for beat in demo_script.PROFILES['full']:
            self.assertIn(beat.view, ('attacker', 'operator'))

    def test_required_beats_carry_a_proof(self):
        """Un beat obligatorio sin `expect` volveria el veredicto una opinion."""
        for beat in demo_script.PROFILES['full']:
            if beat.required:
                with self.subTest(beat=beat.key):
                    self.assertIsNotNone(beat.expect)

    def test_profiles_are_non_empty_and_ordered(self):
        for name, chosen in demo_script.PROFILES.items():
            with self.subTest(profile=name):
                self.assertTrue(chosen)
                acts = [b.act for b in chosen]
                self.assertEqual(acts, sorted(acts))

    def test_safe_profile_avoids_network_and_graphics(self):
        """El perfil de respaldo existe para cuando no hay red ni ventana.

        Tampoco puede depender de `wine-crt`: ese comando necesita el sysroot
        que prepara tools/wine-stage.sh, y ese script necesita podman y red.
        Un respaldo que exige una preparacion que puede faltar no es un
        respaldo, y el modo de fallo aparece en la mesa.
        """
        keys = {b.key for b in demo_script.PROFILES['safe']}
        for needs_network_or_display in ('a2.pip', 'a2.tls', 'a3.gtk', 'a3.doom'):
            self.assertNotIn(needs_network_or_display, keys)
        self.assertNotIn('a3.wine', keys)
        self.assertIn('a2.gnu', keys)

    def test_default_profile_has_a_passing_run_behind_it(self):
        """El comando obvio no puede ser el que tarda media hora en fallar.

        Si alguien promueve `full` a defecto sin corrida propia, esto lo para
        aca en vez de en la mesa.
        """
        self.assertIn(demo_script.DEFAULT_PROFILE, demo_script.VERIFIED)

    def test_verified_profiles_exist(self):
        for name in demo_script.VERIFIED:
            self.assertIn(name, demo_script.PROFILES)

    def test_act_filter(self):
        only_first = demo_script.beats('full', acts=(1,))
        self.assertTrue(only_first)
        self.assertEqual({b.act for b in only_first}, {1})

    def test_unknown_profile_is_rejected(self):
        with self.assertRaises(ValueError):
            demo_script.beats('no-existe')

    def test_empty_act_selection_is_rejected(self):
        with self.assertRaises(ValueError):
            demo_script.beats('short', acts=(3,))

    def test_budget_is_positive(self):
        self.assertGreater(demo_script.budget_seconds(
            demo_script.PROFILES['full']), 0)


class Keystrokes(unittest.TestCase):
    def test_known_mapping(self):
        self.assertEqual(keystrokes('cat /tmp/a-b'),
                         ['c', 'a', 't', 'spc', 'slash', 't', 'm', 'p',
                          'slash', 'a', 'minus', 'b'])

    def test_shifted_symbols(self):
        self.assertEqual(keystrokes('A>_'),
                         ['shift-a', 'shift-dot', 'shift-minus'])

    def test_digits(self):
        self.assertEqual(keystrokes('gtk3'), ['g', 't', 'k', '3'])

    def test_untypeable_raises(self):
        """Falla fuerte: tipear a medias es peor que no arrancar."""
        with self.assertRaises(ValueError):
            keystrokes('café')


class _FakeProcess:
    """Un QEMU que sigue vivo, para ejercitar wait() sin arrancar nada."""

    def poll(self):
        return None


class _FakeOwner:
    process = _FakeProcess()


class WaitOffsets(unittest.TestCase):
    """El veredicto depende de que un marcador viejo no valide un beat nuevo.

    Es el modo de fallo que vuelve verde cualquier corrida: el serial de un
    arranque tiene decenas de miles de bytes, y varias frases del guion
    aparecen mas de una vez.
    """

    def setUp(self):
        self.dir = Path(__file__).resolve().parent / '_wait_tmp'
        self.dir.mkdir(exist_ok=True)
        self.stage = Stage(ROOT, self.dir)
        self.stage.owner = _FakeOwner()

    def tearDown(self):
        for item in self.dir.iterdir():
            item.unlink()
        self.dir.rmdir()

    def write(self, text):
        self.stage.serial.write_bytes(text.encode())

    def test_match_returns_absolute_offset(self):
        self.write('ruido\nOPERATOR CONSOLE\n')
        self.assertEqual(self.stage.wait('OPERATOR CONSOLE', 1), 6)

    def test_marker_before_start_does_not_count(self):
        self.write('OPERATOR CONSOLE\nmas ruido\n')
        self.assertIsNone(self.stage.wait('OPERATOR CONSOLE', 1, start=17))

    def test_second_occurrence_after_start_counts(self):
        self.write('OPERATOR CONSOLE\nx\nOPERATOR CONSOLE\n')
        found = self.stage.wait('OPERATOR CONSOLE', 1, start=17)
        self.assertEqual(found, 19)

    def test_absent_marker_returns_none(self):
        self.write('nada relevante\n')
        self.assertIsNone(self.stage.wait('OPERATOR CONSOLE', 1))


class StageArgv(unittest.TestCase):
    def setUp(self):
        self.stage = Stage(ROOT, Path('/tmp/sotos-demo-argv-test'))

    def _argv(self, **kwargs):
        for name, value in kwargs.items():
            setattr(self.stage, name, value)
        try:
            return self.stage.argv()
        except Exception as error:            # imagenes ausentes en CI
            self.skipTest('sin imagenes de build: %s' % error)

    def test_virtio_gpu_is_the_only_scanout(self):
        """Sin -vga none QEMU agrega una VGA y la ventana muestra la equivocada."""
        argv = self._argv()
        self.assertIn('-vga', argv)
        self.assertEqual(argv[argv.index('-vga') + 1], 'none')
        self.assertIn('virtio-gpu-pci', argv)

    def test_keyboard_is_present(self):
        """Sin teclado virtio no hay `sendkey`, y sin `sendkey` no hay demo."""
        self.assertIn('virtio-keyboard-pci', self._argv())

    def test_forwards_are_optional(self):
        with_fwd = ' '.join(self._argv(forward=True))
        self.assertIn('hostfwd=tcp::18022-:22', with_fwd)
        without = ' '.join(self._argv(forward=False))
        self.assertNotIn('hostfwd', without)

    def test_kvm_is_optional(self):
        self.assertIn('-enable-kvm', self._argv(kvm=True))
        self.assertNotIn('-enable-kvm', self._argv(kvm=False))


if __name__ == '__main__':
    unittest.main()
