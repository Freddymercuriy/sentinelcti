"""Module 8 pipeline over stored items (stage 2): normalize, extract, region, classify, cluster, asset match.

Runs after storage as Celery tasks on the ``regional`` queue (``app.regional.tasks``); the entry point is
``app.regional.pipeline.process.process_items``. Every step reads only the stored, masked text.
"""
