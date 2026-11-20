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
from demo.stage import Stage, choose_display, keystrokes, parse_resolution   # noqa: E402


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

    def test_the_catastrophic_fault_is_watched_for(self):
        """Un abort del root server tiene que invalidar la corrida.

        Faltaba: se detectaba solo de rebote, porque venia acompanado de un
        code=139. Un abort sin 139 habria salido en verde.
        """
        watched = " ".join(demo_script.HOST_FAULTS)
        self.assertIn("root server abort", watched)

    def test_host_and_contained_faults_are_disjoint(self):
        """Un patron no puede ser a la vez fallo del host y contencion sana."""
        self.assertFalse(set(demo_script.HOST_FAULTS) &
                         set(demo_script.CONTAINED_FAULTS))

    def test_a_contained_client_is_not_a_host_fault(self):
        """code=139 es el cap de faults haciendo su trabajo, no una caida."""
        self.assertIn(r"code=139", demo_script.CONTAINED_FAULTS)
        self.assertNotIn(r"code=139", demo_script.HOST_FAULTS)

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


class ViewTransitions(unittest.TestCase):
    """El F12 es un toggle, y quien lo manda tiene que saber donde esta."""

    def test_every_view_used_has_a_marker(self):
        for beat in demo_script.PROFILES['full']:
            with self.subTest(beat=beat.key):
                self.assertIn(beat.view, demo_script.VIEW_MARKERS)

    def test_no_beat_sends_f12_by_hand(self):
        """Si un beat manda F12 y el ejecutor tambien, se cancelan.

        La pantalla queda en la vista contraria a la pedida y el guion tipea
        igual, que es el modo de fallo mas caro: comandos del operador contra
        la shell del atacante, en vivo.
        """
        for beat in demo_script.PROFILES['full']:
            with self.subTest(beat=beat.key):
                self.assertNotIn('f12', beat.keys)

    def test_boot_readiness_is_not_a_beat(self):
        """Esperar el arranque es precondicion de la corrida, no un beat.

        Si un beat la tuviera, filtrar actos la dejaria afuera y el ejecutor
        tecleria contra un invitado a medio arrancar. Medido: el primer F12 se
        pierde y el acto empieza en la vista equivocada.
        """
        for beat in demo_script.PROFILES['full']:
            with self.subTest(beat=beat.key):
                self.assertNotEqual(beat.expect, demo_script.BOOT_READY)

    def test_boot_lands_on_the_attacker_view(self):
        stage = Stage(ROOT, Path('/tmp/sotos-demo-view-test'))
        self.assertEqual(stage.view, 'attacker')

    def test_ensure_view_does_nothing_when_already_there(self):
        """Sin QEMU: si ya estas en la vista, no se toca el monitor."""
        stage = Stage(ROOT, Path('/tmp/sotos-demo-view-test'))
        self.assertTrue(stage.ensure_view('attacker',
                                          demo_script.VIEW_MARKERS['attacker']))
        self.assertEqual(stage.view, 'attacker')

    def test_failed_flip_leaves_the_view_unknown(self):
        """Un flip fallido NO puede dejar la vista vieja anotada.

        El sendkey ya salio, asi que la pantalla puede haber cambiado igual.
        Si el objeto sigue afirmando la vista vieja, la llamada siguiente manda
        un SEGUNDO F12 y saca la pantalla de la vista pedida: el toggle a
        ciegas que ensure_view existe para evitar.
        """
        stage = Stage(ROOT, Path('/tmp/sotos-demo-view-test'))
        stage.sendkey = lambda qkey: None          # el F12 se "entrega"
        stage.wait = lambda *a, **k: None          # su marcador nunca llega
        self.assertFalse(stage.ensure_view('operator',
                                           demo_script.VIEW_MARKERS['operator']))
        self.assertIsNone(stage.view)

    def test_unknown_view_resyncs_before_toggling_again(self):
        """Con la vista desconocida, primero se re-lee; recien despues F12.

        Un flip lento (medido: mas de 8 s) llega igual. Volver a togglear sin
        mirar lo desharia.
        """
        stage = Stage(ROOT, Path('/tmp/sotos-demo-view-test'))
        stage.view = None
        stage._flip_start = 0
        stage.wait = lambda *a, **k: 42            # el marcador SI estaba
        sent = []
        stage.sendkey = lambda qkey: sent.append(qkey)
        self.assertTrue(stage.ensure_view('operator',
                                          demo_script.VIEW_MARKERS['operator']))
        self.assertEqual(stage.view, 'operator')
        self.assertEqual(sent, [])                 # no se mando otro F12


class BeatTyping(unittest.TestCase):
    """Nada se teclea sin estar en la vista pedida."""

    def test_beat_types_nothing_when_the_view_was_not_reached(self):
        """El modo de fallo mas caro de toda la herramienta.

        Con la pantalla en la shell canary, `wine-crt` o `egress-pip` no son
        texto inerte: se EJECUTAN en el honeypot, en vivo. El beat tiene que
        cortar, no tipear y dejar que el veredicto lo disfrace de marcador
        faltante.
        """
        from demo import auto as demo_auto

        typed = []

        class _Stage:
            def offset(self):
                return 0

            def ensure_view(self, want, marker, budget=90):
                return False

            def sendkey(self, qkey):
                typed.append(qkey)

            def type_line(self, text, enter=True):
                typed.append(text)

        beat = demo_script.PROFILES['full'][-1]
        record = demo_auto.run_beat(_Stage(), beat, None)
        self.assertEqual(typed, [])
        self.assertEqual(record['result'], 'view')
        self.assertFalse(record['view_reached'])

    def test_a_view_miss_is_not_a_pass(self):
        record = {'result': 'view', 'required': True, 'key': 'a3.gtk'}
        self.assertEqual(demo_auto_verdict([record]), 'INCOMPLETE')


def demo_auto_verdict(records):
    from demo import auto as demo_auto
    return demo_auto.verdict_of(records, host_faults=[])


class Resolution(unittest.TestCase):
    """El tope sale de GPU_MAX_FB_PAGES, no de una preferencia."""

    def test_parses(self):
        self.assertEqual(parse_resolution('1920x1080'), (1920, 1080))
        self.assertEqual(parse_resolution('1280X800'), (1280, 800))

    def test_rejects_what_the_guest_cannot_map(self):
        """8 MiB de framebuffer a 4 B/pixel · 2560x1440 no entra.

        Se rechaza aca y no en el invitado porque alla el sintoma seria un
        arranque a medias que no menciona la resolucion.
        """
        with self.assertRaises(ValueError):
            parse_resolution('2560x1440')

    def test_rejects_garbage(self):
        for bad in ('1920', 'axb', '', '0x0', '-1x10'):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    parse_resolution(bad)


class DisplayChoice(unittest.TestCase):
    """Con GTK el invitado queda a 640x480 (26 columnas a escala 3): auto prefiere SDL."""

    HELP_WITH_SDL = "Available display backend types:\nnone\ngtk\nsdl\negl-headless\ncurses\n"
    HELP_WITHOUT_SDL = "Available display backend types:\nnone\ngtk\ncurses\n"

    def test_auto_prefers_sdl_when_qemu_has_it(self):
        self.assertEqual(choose_display("auto", self.HELP_WITH_SDL), "sdl")

    def test_auto_falls_back_to_gtk(self):
        self.assertEqual(choose_display("auto", self.HELP_WITHOUT_SDL), "gtk")
        self.assertEqual(choose_display("auto", ""), "gtk")

    def test_explicit_choices_are_kept(self):
        for name in ("gtk", "sdl", "none"):
            with self.subTest(display=name):
                self.assertEqual(choose_display(name, self.HELP_WITH_SDL), name)

    def test_the_default_is_auto(self):
        """El defecto de los dos modos es auto, no gtk: es lo que arregla la mesa."""
        from demo import auto as demo_auto, live as demo_live
        for module in (demo_auto, demo_live):
            with self.subTest(module=module.__name__):
                src = Path(module.__file__).read_text()
                self.assertIn('"--display", default="auto"', src)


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

    def test_resolution_reaches_the_gpu_device(self):
        """Medido: el invitado sigue xres/yres y fija su scanout ahi."""
        argv = " ".join(self._argv(res=parse_resolution("1920x1080")))
        self.assertIn("virtio-gpu-pci,xres=1920,yres=1080", argv)

    def test_no_resolution_leaves_the_device_alone(self):
        argv = " ".join(self._argv(res=None))
        self.assertIn("virtio-gpu-pci", argv)
        self.assertNotIn("xres", argv)

    def test_kvm_is_optional(self):
        self.assertIn('-enable-kvm', self._argv(kvm=True))
        self.assertNotIn('-enable-kvm', self._argv(kvm=False))


if __name__ == '__main__':
    unittest.main()
