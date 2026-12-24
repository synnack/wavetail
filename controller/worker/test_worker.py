#!/usr/bin/env python3
import base64, json, os, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, 'floorplan_worker.py')

def run_worker(fmt, filename, data, options=None, env_extra=None):
    d = tempfile.mkdtemp(prefix='fp-worker-test-')
    try:
        inp = os.path.join(d, 'in.bin')
        out = os.path.join(d, 'out')
        os.makedirs(out)
        open(inp, 'wb').write(data)
        env = os.environ.copy()
        if env_extra: env.update(env_extra)
        p = subprocess.run([sys.executable, WORKER, '--input', inp, '--output-dir', out,
                            '--format', fmt, '--filename', filename, '--options', json.dumps(options or {})],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30)
        res = json.loads(p.stdout.decode() or '{}')
        if not res.get('ok'):
            return res, None
        return res, json.load(open(os.path.join(out, 'model.json')))
    finally:
        shutil.rmtree(d, ignore_errors=True)

class WorkerTests(unittest.TestCase):
    def test_svg_model_and_svg_sanitized(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="10m" height="5m" viewBox="0 0 100 50"><line x1="0" y1="0" x2="100" y2="0"/><line x1="100" y1="0" x2="100" y2="50"/></svg>'
        res, model = run_worker('svg', 'a.svg', svg)
        self.assertTrue(res['ok'])
        self.assertEqual(len(model['floors']), 1)
        self.assertEqual(model['floors'][0]['id'], '0')
        self.assertEqual(model['floors'][0]['width_m'], 10.0)
        self.assertEqual(len(model['floors'][0]['walls']), 2)
        self.assertNotIn('<script', model['floors'][0]['svg'].lower())

    def test_synthetic_office_svg_fixture_full_sheet_and_walls(self):
        base = os.path.join(HERE, '..', '..', 'tests', 'wavetail-stacked-offices')
        svg_path = os.path.join(base, 'svg', '00-open-plan.svg')
        truth_path = os.path.join(base, 'truth', '00-open-plan.json')
        data = open(svg_path, 'rb').read()
        res, model = run_worker('svg', '00-open-plan.svg', data)
        self.assertTrue(res['ok'], res)
        floor = model['floors'][0]
        truth = json.load(open(truth_path))
        self.assertEqual(floor['id'], '0')
        self.assertAlmostEqual(floor['width_m'], 32.0, places=5)
        self.assertAlmostEqual(floor['height_m'], 22.0, places=5)
        self.assertAlmostEqual(floor['scale_m_per_unit'], 0.001, places=9)
        self.assertEqual(len(floor['walls']), len(truth['wall_segments']))
        first = floor['walls'][0]
        c = truth['wall_segments'][0]['centerline_mm']
        self.assertAlmostEqual(first['start']['x'], c[0][0] / 1000.0, places=5)
        self.assertAlmostEqual(first['start']['y'], c[0][1] / 1000.0, places=5)
        self.assertAlmostEqual(first['end']['x'], c[1][0] / 1000.0, places=5)
        self.assertAlmostEqual(first['end']['y'], c[1][1] / 1000.0, places=5)
        self.assertEqual(first['profile'], 'brick')
        profiles = {w['profile'] for w in floor['walls']}
        self.assertEqual(profiles, {'brick', 'low_e_glazing', 'concrete'})

    def test_raster_background(self):
        png = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=')
        res, model = run_worker('raster', 'a.png', png, {'width_m': 5.0})
        self.assertTrue(res['ok'])
        self.assertEqual(model['floors'][0]['id'], '0')
        self.assertIn('data:image/png;base64,', model['floors'][0]['svg'])
        self.assertTrue(any('raster' in w for w in model['source']['warnings']))

    def test_synthetic_office_raster_fixtures_keep_full_sheet(self):
        base = os.path.join(HERE, '..', '..', 'tests', 'wavetail-stacked-offices')
        for sub, name in [('png', '00-open-plan.png'), ('jpeg', '00-open-plan.jpg')]:
            with open(os.path.join(base, sub, name), 'rb') as f:
                data = f.read()
            res, model = run_worker('raster', name, data)
            self.assertTrue(res['ok'], res)
            floor = model['floors'][0]
            self.assertEqual(floor['id'], '0')
            self.assertAlmostEqual(floor['width_m'], 32.0, places=5)
            self.assertAlmostEqual(floor['height_m'], 22.0, places=5)
            self.assertIn('data:image/', floor['svg'])

    def test_pdf_vector_and_raster_fallback(self):
        d = tempfile.mkdtemp(prefix='fp-pdf-bin-')
        try:
            pdf = b'%PDF-1.4\n%fake\n'
            svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="20m" height="10m" viewBox="0 0 200 100"><line x1="0" y1="0" x2="200" y2="0"/><line x1="200" y1="0" x2="200" y2="100"/></svg>'
            cairo = os.path.join(d, 'pdftocairo')
            open(cairo, 'w').write('#!/bin/sh\nout=""; for a in "$@"; do out="$a"; done\nprintf %s "' + svg.decode().replace('"','\\"') + '" > "$out"\n')
            os.chmod(cairo, 0o755)
            res, model = run_worker('pdf', 'a.pdf', pdf, env_extra={'PATH': d + ':' + os.environ.get('PATH','')})
            self.assertTrue(res['ok'], res)
            self.assertEqual(len(model['floors'][0]['walls']), 2)
            self.assertEqual(model['floors'][0]['width_m'], 20.0)
            os.unlink(cairo)
            png = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=')
            ppm = os.path.join(d, 'pdftoppm')
            open(ppm, 'w').write('#!/bin/sh\nprefix=""; for a in "$@"; do prefix="$a"; done\n' + sys.executable + ' - "$prefix.png" <<\'P\'\nimport sys,base64\nopen(sys.argv[1],"wb").write(base64.b64decode("' + base64.b64encode(png).decode() + '"))\nP\n')
            os.chmod(ppm, 0o755)
            res, model = run_worker('pdf', 'a.pdf', pdf, env_extra={'PATH': d + ':' + os.environ.get('PATH','')})
            self.assertTrue(res['ok'], res)
            self.assertIn('data:image/png;base64,', model['floors'][0]['svg'])
            self.assertEqual(len(model['floors'][0]['walls']), 0)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_dxf_ifc_dwg_if_available(self):
        try:
            import ezdxf
        except Exception:
            ezdxf = None
        if ezdxf:
            d = tempfile.mkdtemp(prefix='fp-dxf-')
            try:
                doc = ezdxf.new(); msp = doc.modelspace()
                msp.add_line((0,0), (10000,0), dxfattribs={'layer':'FLOOR_1_WALL'})
                msp.add_line((10000,0), (10000,8000), dxfattribs={'layer':'FLOOR_1_WALL'})
                msp.add_line((0,0), (5000,0), dxfattribs={'layer':'FLOOR_2_WALL'})
                doc.header['$INSUNITS'] = 4
                path = os.path.join(d, 'a.dxf'); doc.saveas(path)
                data = open(path,'rb').read()
                res, model = run_worker('dxf', 'a.dxf', data)
                self.assertTrue(res['ok'], res)
                self.assertEqual(len(model['floors']), 2)
                self.assertEqual(model['floors'][0]['width_m'], 10.0)
                fake = os.path.join(d, 'dwg2dxf')
                open(fake, 'w').write('#!/bin/sh\ncp "' + path + '" "$2"\n')
                os.chmod(fake, 0o755)
                res, model = run_worker('dwg', 'a.dwg', b'AC1032fake', env_extra={'PATH': d + ':' + os.environ.get('PATH','')})
                self.assertTrue(res['ok'], res)
                self.assertEqual(len(model['floors']), 2)
            finally:
                shutil.rmtree(d, ignore_errors=True)
        try:
            import ifcopenshell, ifcopenshell.api
        except Exception:
            ifcopenshell = None
        if ifcopenshell:
            m = ifcopenshell.api.run('project.create_file')
            proj = ifcopenshell.api.run('root.create_entity', m, ifc_class='IfcProject', name='Test')
            ifcopenshell.api.run('unit.assign_unit', m, length={'is_metric':True,'raw':'METRE'})
            site = ifcopenshell.api.run('root.create_entity', m, ifc_class='IfcSite', name='Site')
            bld = ifcopenshell.api.run('root.create_entity', m, ifc_class='IfcBuilding', name='Bld')
            st = ifcopenshell.api.run('root.create_entity', m, ifc_class='IfcBuildingStorey', name='Ground')
            ifcopenshell.api.run('aggregate.assign_object', m, products=[site], relating_object=proj)
            ifcopenshell.api.run('aggregate.assign_object', m, products=[bld], relating_object=site)
            ifcopenshell.api.run('aggregate.assign_object', m, products=[st], relating_object=bld)
            ctx = ifcopenshell.api.run('context.add_context', m, context_type='Model')
            wall = ifcopenshell.api.run('root.create_entity', m, ifc_class='IfcWall', name='Wall1')
            ifcopenshell.api.run('spatial.assign_container', m, products=[wall], relating_structure=st)
            rep = ifcopenshell.api.run('geometry.add_wall_representation', m, context=ctx, length=5.0, height=3.0, thickness=0.2)
            ifcopenshell.api.run('geometry.assign_representation', m, product=wall, representation=rep)
            d = tempfile.mkdtemp(prefix='fp-ifc-')
            try:
                path = os.path.join(d, 'a.ifc'); m.write(path)
                res, model = run_worker('ifc', 'a.ifc', open(path,'rb').read())
                self.assertTrue(res['ok'], res)
                self.assertEqual(len(model['floors']), 1)
                self.assertEqual(len(model['floors'][0]['walls']), 1)
            finally:
                shutil.rmtree(d, ignore_errors=True)

if __name__ == '__main__':
    unittest.main()
